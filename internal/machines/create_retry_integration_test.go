//go:build integration

package machines

import (
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Interrupted-create evidence for M2-03. Create commits the operation, machine,
// reservation, incarnation, outbox command and admission result in a single
// transaction, so the crash windows reduce to: before that commit, after it
// but before the node acknowledges, and after acknowledgement but before any
// runtime observation.

func createRows(t *testing.T, f schedulingEnv) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, table := range []string{"operations", "machines", "machine_reservations", "machine_incarnations", "outbox_events", "machine_command_receipts", "operation_transitions"} {
		var n int
		if e := f.db.QueryRowContext(f.ctx, "SELECT count(*) FROM "+table).Scan(&n); e != nil {
			t.Fatal(table, e)
		}
		out[table] = n
	}
	return out
}

// The control-plane connection dies after the operation, machine and
// reservation rows were written but while the outbox insert is in flight.
func TestCreateCrashBeforeCommitLeavesNothingAndRetries(t *testing.T) {
	f := schedulingFixture(t)
	for _, q := range []string{
		`CREATE FUNCTION stall_outbox() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_sleep(30); RETURN NEW; END$$`,
		`CREATE TRIGGER stall_outbox BEFORE INSERT ON outbox_events FOR EACH ROW EXECUTE FUNCTION stall_outbox()`,
	} {
		if _, e := f.db.ExecContext(f.ctx, q); e != nil {
			t.Fatal(e)
		}
	}
	key := "crash-before-commit"
	done := make(chan error, 1)
	go func() {
		_, _, e := f.s.Create(f.ctx, "operator", "project", key, f.template.ID)
		done <- e
	}()
	// The stalled insert is this fixture's backend (admissionFixture tags them
	// with application_name): another test process's stalled insert must not
	// be picked, and so terminated, instead.
	var pid int
	deadline := time.Now().Add(10 * time.Second)
	for {
		e := f.db.QueryRowContext(f.ctx, `SELECT pid FROM pg_stat_activity WHERE wait_event='PgSleep' AND query LIKE 'INSERT INTO outbox_events%' AND application_name=current_setting('application_name') AND pid<>pg_backend_pid()`).Scan(&pid)
		if e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("admission never reached the outbox insert", e)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rows := createRows(t, f); rows["operations"] != 0 || rows["machines"] != 0 || rows["machine_reservations"] != 0 {
		t.Fatal("uncommitted admission visible", rows)
	}
	var terminated bool
	if e := f.db.QueryRowContext(f.ctx, `SELECT pg_terminate_backend($1)`, pid).Scan(&terminated); e != nil || !terminated {
		t.Fatal(terminated, e)
	}
	if e := <-done; e == nil {
		t.Fatal("create survived backend termination")
	}
	if _, e := f.db.ExecContext(f.ctx, `DROP TRIGGER stall_outbox ON outbox_events`); e != nil {
		t.Fatal(e)
	}
	if rows := createRows(t, f); rows["operations"] != 0 || rows["machines"] != 0 || rows["machine_reservations"] != 0 || rows["outbox_events"] != 0 {
		t.Fatal("crash left partial admission", rows)
	}
	m, replayed, e := f.s.Create(f.ctx, "operator", "project", key, f.template.ID)
	if e != nil || replayed {
		t.Fatal("retry after pre-commit crash must be a fresh admission", replayed, e)
	}
	again, replayed, e := f.s.Create(f.ctx, "operator", "project", key, f.template.ID)
	if e != nil || !replayed || !reflect.DeepEqual(m, again) {
		t.Fatal("replay", e)
	}
	assertAdmissionRows(t, f.db, f.ctx, 1)
	assertCapacityInvariant(t, f.db, f.ctx)
}

// The create committed but the client never saw the response, and the node
// fetched the command but crashed before acknowledging it.
func TestCreateRetryAfterCommitBeforeAck(t *testing.T) {
	f := schedulingFixture(t)
	cert := deliveryCert(t, f.db, f.ctx, "node-a")
	key := "lost-response"
	first, _, e := f.s.Create(f.ctx, "operator", "project", key, f.template.ID)
	if e != nil {
		t.Fatal(e)
	}
	delivered, e := f.s.NextCommand(f.ctx, cert)
	if e != nil || delivered == nil || delivered.OperationID != first.OperationID {
		t.Fatal(delivered, e)
	}
	type outcome struct {
		m        Machine
		replayed bool
		e        error
	}
	results := make(chan outcome, 16)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, r, e := f.s.Create(f.ctx, "operator", "project", key, f.template.ID)
			results <- outcome{m, r, e}
		}()
	}
	wg.Wait()
	close(results)
	for r := range results {
		if r.e != nil || !r.replayed || !reflect.DeepEqual(r.m, first) {
			t.Fatal("concurrent retry diverged", r.replayed, r.e)
		}
	}
	other, _, e := f.s.RegisterTemplate(f.ctx, "admin", strings.Repeat("7", 32), TemplateSpec{Name: "changed", Pool: "lab", ArtifactPolicyID: f.policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512})
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = f.s.Create(f.ctx, "operator", "project", key, other.ID); !errors.Is(e, ErrConflict) {
		t.Fatal("changed body under same key", e)
	}
	again, e := f.s.NextCommand(f.ctx, cert)
	if e != nil || again == nil || again.SHA256() != delivered.SHA256() {
		t.Fatal("unacknowledged command must be redelivered unchanged", e)
	}
	if rows := createRows(t, f); rows["operations"] != 1 || rows["machines"] != 1 || rows["machine_reservations"] != 1 || rows["outbox_events"] != 1 || rows["machine_command_receipts"] != 0 {
		t.Fatal(rows)
	}
	if _, e = f.s.AckCommand(f.ctx, cert, again.OperationID, again.SHA256()); e != nil {
		t.Fatal(e)
	}
	assertCapacityInvariant(t, f.db, f.ctx)
}

// The node acknowledged (durable receipt) and then crashed before reporting
// any runtime observation. Retries replay; nothing is redelivered or doubled;
// commands with a stale generation or a foreign assignment are refused.
func TestCreateRetryAfterAckBeforeObservationAndStaleCommands(t *testing.T) {
	f := schedulingFixture(t)
	f.node(t, "node-b", "b1", 2)
	certA := deliveryCert(t, f.db, f.ctx, "node-a")
	certB := deliveryCert(t, f.db, f.ctx, "node-b")
	key := "acked"
	first, _, e := f.s.Create(f.ctx, "operator", "project", key, f.template.ID)
	if e != nil || first.NodeID != "node-a" {
		t.Fatal(first.NodeID, e)
	}
	c, e := f.s.NextCommand(f.ctx, certA)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	receipt, e := f.s.AckCommand(f.ctx, certA, c.OperationID, c.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	m, replayed, e := f.s.Create(f.ctx, "operator", "project", key, f.template.ID)
	if e != nil || !replayed || !reflect.DeepEqual(m, first) {
		t.Fatal("post-ack retry", replayed, e)
	}
	if next, e := f.s.NextCommand(f.ctx, certA); e != nil || next != nil {
		t.Fatal("acknowledged command redelivered", next, e)
	}
	if again, e := f.s.AckCommand(f.ctx, certA, c.OperationID, c.SHA256()); e != nil || !reflect.DeepEqual(again, receipt) {
		t.Fatal("ack replay changed", e)
	}
	stale := *c
	stale.Generation = c.Generation + 1
	foreign := *c
	foreign.AssignmentID = strings.Repeat("f", 32)
	epoch := *c
	epoch.Epoch = c.Epoch + 1
	for name, bad := range map[string]Command{"generation": stale, "assignment": foreign, "epoch": epoch} {
		if _, e = f.s.AckCommand(f.ctx, certA, bad.OperationID, bad.SHA256()); !errors.Is(e, ErrConflict) {
			t.Fatal(name, "ack", e)
		}
		if _, _, e = f.s.ObserveRuntime(f.ctx, certA, runtimeReport(bad, "running", true)); !errors.Is(e, ErrConflict) {
			t.Fatal(name, "observation", e)
		}
		tx, e := f.db.BeginTx(f.ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		if e = deliveryAuthority(f.ctx, tx, certA, bad); !errors.Is(e, ErrConflict) {
			t.Fatal(name, "authority", e)
		}
		tx.Rollback()
	}
	// The command is bound to node-a; another enrolled node cannot ack or report it.
	if _, e = f.s.AckCommand(f.ctx, certB, c.OperationID, c.SHA256()); e == nil {
		t.Fatal("cross-node ack accepted")
	}
	if _, _, e = f.s.ObserveRuntime(f.ctx, certB, runtimeReport(*c, "running", true)); e == nil {
		t.Fatal("cross-node observation accepted")
	}
	if rows := createRows(t, f); rows["operations"] != 1 || rows["machines"] != 1 || rows["machine_reservations"] != 1 || rows["machine_command_receipts"] != 1 || rows["operation_transitions"] != 0 {
		t.Fatal(rows)
	}
	// Host restart: the agent rediscovers its runtime and reports it once.
	r, _, e := f.s.ObserveRuntime(f.ctx, certA, runtimeReport(*c, "running", true))
	if e != nil || !r.Applied || r.ObservedState != "running" || !r.ReservationsHeld {
		t.Fatal(r, e)
	}
	if m, replayed, e = f.s.Create(f.ctx, "operator", "project", key, f.template.ID); e != nil || !replayed || m.ID != first.ID {
		t.Fatal("post-observation retry", e)
	}
	if rows := createRows(t, f); rows["operations"] != 1 || rows["machines"] != 1 || rows["machine_reservations"] != 1 || rows["machine_incarnations"] != 1 {
		t.Fatal(rows)
	}
	assertCapacityInvariant(t, f.db, f.ctx)
}

// Plan §5: an expired or abandoned reservation may be released only after
// reconciling whether the runtime exists. There is no time-based release:
// age, a stale node and a terminal-looking operation do not free capacity;
// only an exact host receipt does, and only for the dimension it proves.
func TestReservationReleaseRequiresProvenTerminalState(t *testing.T) {
	f := schedulingFixture(t)
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	if f.s.signer, e = executiongrant.NewSigner(key); e != nil {
		t.Fatal(e)
	}
	f.capacity(t, "node-a", 1)
	cert := deliveryCert(t, f.db, f.ctx, "node-a")
	first, _, e := f.s.Create(f.ctx, "operator", "project", "abandoned", f.template.ID)
	if e != nil {
		t.Fatal(e)
	}
	c, e := f.s.NextCommand(f.ctx, cert)
	if e != nil || c == nil {
		t.Fatal(e)
	}
	if _, e = f.s.AckCommand(f.ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	for _, q := range []string{
		`UPDATE machines SET created_at=created_at-interval '30 days'`,
		`UPDATE operations SET created_at=created_at-interval '30 days'`,
		`UPDATE machine_command_receipts SET received_at=received_at-interval '30 days'`,
		`UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '30 days' WHERE id='node-a'`,
	} {
		if _, e = f.db.ExecContext(f.ctx, q); e != nil {
			t.Fatal(q, e)
		}
	}
	held := func() (compute, disk, full bool) {
		t.Helper()
		if e := f.db.QueryRowContext(f.ctx, `SELECT compute_released_at IS NULL,disk_released_at IS NULL,released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, first.ID).Scan(&compute, &disk, &full); e != nil {
			t.Fatal(e)
		}
		return
	}
	if cp, d, all := held(); !cp || !d || !all {
		t.Fatal("aged reservation released", cp, d, all)
	}
	if _, _, e = f.s.Delete(f.ctx, "operator", "project", first.ID, "delete-pending"); !errors.Is(e, ErrConflict) {
		t.Fatal("unobserved assignment deleted without runtime reconciliation", e)
	}
	if e = f.s.ConfigureCapacity(f.ctx, "admin", "node-a", Capacity{VCPUs: 64, MemoryMiB: slotMiB - 1, DiskMiB: slotMiB, Maintenance: true}); !errors.Is(e, ErrConflict) {
		t.Fatal("capacity lowered beneath unreconciled reservation", e)
	}
	// Even a terminal-looking operation status does not release capacity.
	if _, e = f.db.ExecContext(f.ctx, `UPDATE operations SET status='canceled' WHERE id=$1`, first.OperationID); e != nil {
		t.Fatal(e)
	}
	if _, e = f.db.ExecContext(f.ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if _, _, e = f.s.Create(f.ctx, "operator", "project", "replacement", f.template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("abandoned slot reused before reconciliation", e)
	}
	// The host proves the runtime never started and cleanup was verified:
	// compute is released; disk stays owned until deletion.
	stopped := runtimeReport(*c, "stopped", false)
	if r, _, e := f.s.ObserveRuntime(f.ctx, cert, stopped); e != nil || !r.Applied || !r.ReservationsHeld {
		t.Fatal(r, e)
	}
	if cp, d, all := held(); cp || !d || !all {
		t.Fatal("failed start must release only compute", cp, d, all)
	}
	if _, _, e = f.s.Create(f.ctx, "operator", "project", "replacement", f.template.ID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("disk of a stopped machine reused before deletion", e)
	}
	d, _, e := f.s.Delete(f.ctx, "operator", "project", first.ID, "delete")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.s.AuthorizeDelete(f.ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	if cp, dk, all := held(); cp || !dk || !all {
		t.Fatal("authorization released resources", cp, dk, all)
	}
	if _, _, e = f.s.CompleteDelete(f.ctx, cert, deleteReceipt(*c, d, stopped)); e != nil {
		t.Fatal(e)
	}
	if _, _, all := held(); all {
		t.Fatal("exact delete receipt did not release")
	}
	if m, _, e := f.s.Create(f.ctx, "operator", "project", "replacement", f.template.ID); e != nil || m.NodeID != "node-a" {
		t.Fatal("released slot unavailable", e)
	}
	assertCapacityInvariant(t, f.db, f.ctx)
}
