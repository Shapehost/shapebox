//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

// Hold the first admission after the requested event, while another request
// with its key is already waiting. An unrelated project must still be able
// to use the second node before the first transaction's outcome is known.
func TestAdmissionQueuedRetryAcrossNodes(t *testing.T) {
	const (
		rollback     = "rollback"
		lostAck      = "lost acknowledgement"
		cancelWriter = "cancel writer"
		cancelWaiter = "cancel waiter"
	)
	for _, scenario := range []string{rollback, lostAck, cancelWriter, cancelWaiter} {
		t.Run(scenario, func(t *testing.T) {
			f := schedulingFixture(t, "peer")
			f.capacity(t, "node-a", 1)
			f.node(t, "node-b", "b1", 1)
			requalify(t, f.ctx, f.db, "node-b", qualificationtest.Requalification{Generation: "repeat('b',64)"})
			history := placementHistory(t, f)
			if _, err := f.db.ExecContext(f.ctx, `
 UPDATE nodes SET reported_generation=repeat('b',64) WHERE id='node-b';
 CREATE TABLE admission_gate(id integer PRIMARY KEY);
 INSERT INTO admission_gate VALUES(1);
 CREATE FUNCTION hold_a() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  PERFORM id FROM admission_gate WHERE id=1 FOR UPDATE;
  RETURN NEW;
 END$$;
 CREATE TRIGGER hold_a AFTER INSERT ON outbox_events FOR EACH ROW
 WHEN (NEW.payload->>'node_id'='node-a') EXECUTE FUNCTION hold_a()`); err != nil {
				t.Fatal(err)
			}
			for _, project := range []string{"project", "peer"} {
				if err := f.s.ConfigureQuota(f.ctx, "admin", project, Quota{Pool: "lab", Machines: 1, VCPUs: 1, MemoryMiB: slotMiB, DiskMiB: slotMiB}); err != nil {
					t.Fatal(err)
				}
			}
			before := auditCount(t, f.ctx, f.db)
			ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
			defer cancel()
			gate, err := f.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Rollback()
			var pid int
			if err := gate.QueryRowContext(ctx, "SELECT pg_backend_pid() FROM admission_gate WHERE id=1 FOR UPDATE").Scan(&pid); err != nil {
				t.Fatal(err)
			}
			type outcome struct {
				m      Machine
				replay bool
				err    error
			}
			create := func(request context.Context, store *Store) <-chan outcome {
				result := make(chan outcome, 1)
				go func() {
					m, replayed, err := store.Create(request, "operator", "project", "same", f.template.ID)
					result <- outcome{m, replayed, err}
				}()
				return result
			}
			waiter := func(blocker int, done <-chan outcome) int {
				t.Helper()
				for {
					var waiter int
					if err := f.db.QueryRowContext(ctx, `SELECT COALESCE(min(pid),0) FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))`, blocker).Scan(&waiter); err != nil {
						t.Fatal(err)
					}
					if waiter != 0 {
						return waiter
					}
					select {
					case result := <-done:
						t.Fatal("admission returned before lock wait", result.err)
					case <-time.After(5 * time.Millisecond):
					}
				}
			}
			writerCtx, stopWriter := context.WithCancel(ctx)
			defer stopWriter()
			retryCtx, stopRetry := context.WithCancel(ctx)
			defer stopRetry()
			store := f.s
			if scenario == rollback || scenario == lostAck {
				store = unconfirmedRelease(t, ctx, f.s, scenario == lostAck)
			}
			first := create(writerCtx, store)
			writer := waiter(pid, first)
			retry := create(retryCtx, f.s)
			waiter(writer, retry)
			peer, replayed, err := f.s.Create(ctx, "operator", "peer", "same", f.template.ID)
			if err != nil || replayed || peer.NodeID != "node-b" || peer.NodeGenerationSHA256 != strings.Repeat("b", 64) {
				t.Fatal("peer could not claim B while A was pending", peer.NodeID, replayed, err)
			}
			assertAdmissionRows(t, f.db, f.ctx, 1)
			bEvent := assertPlacementClaim(t, f, peer, true, true)
			bHistory := history(peer, -1)
			// Confirm the canceled caller returned while the transaction was
			// still gated. Only the peer's committed rows may be visible.
			canceled := func(result outcome) {
				t.Helper()
				if !errors.Is(result.err, context.Canceled) || result.replay || !reflect.DeepEqual(result.m, Machine{}) {
					t.Fatal("unconfirmed assignment exposed", result.err)
				}
				assertAdmissionRows(t, f.db, f.ctx, 1)
				if auditCount(t, f.ctx, f.db) != before+1 {
					t.Fatal("canceled admission left audit evidence")
				}
			}
			switch scenario {
			case cancelWriter:
				stopWriter()
				canceled(<-first)
			case cancelWaiter:
				stopRetry()
				canceled(<-retry)
			}
			if err := gate.Rollback(); err != nil {
				t.Fatal(err)
			}
			var got outcome
			switch scenario {
			case cancelWriter:
				got = <-retry
			case cancelWaiter:
				got = <-first
			default:
				lost := <-first
				if !errors.Is(lost.err, errReleaseCommit) || lost.replay || !reflect.DeepEqual(lost.m, Machine{}) {
					t.Fatal("unconfirmed assignment exposed", lost.err)
				}
				got = <-retry
			}
			if got.err != nil || got.replay != (scenario == lostAck) || got.m.NodeID != "node-a" || got.m.NodeGenerationSHA256 != strings.Repeat("d", 64) {
				t.Fatal("surviving admission disagrees with commit", got.m.NodeID, got.replay, got.err)
			}
			if assertPlacementClaim(t, f, peer, true, true) != bEvent || !reflect.DeepEqual(history(peer, -1), bHistory) {
				t.Fatal("settlement changed B's command or event history")
			}
			for _, m := range []Machine{got.m, peer} {
				event := assertPlacementClaim(t, f, m, true, true)
				again, replay, err := f.s.Create(ctx, "operator", m.ProjectID, "same", f.template.ID)
				if err != nil || !replay || !reflect.DeepEqual(again, m) || event != assertPlacementClaim(t, f, m, true, true) {
					t.Fatal("admission replay changed", err)
				}
				if _, _, err := f.s.Create(ctx, "operator", m.ProjectID, "extra", f.template.ID); !errors.Is(err, ErrQuotaExceeded) {
					t.Fatal("project quota", err)
				}
				page := history(m, -1)
				if page.Terminal || page.Revision != 0 || len(page.Events) != 1 || page.Events[0].OperationID != m.OperationID || len(history(m, 0).Events) != 0 {
					t.Fatal("event cursor changed")
				}
			}
			var audited int
			if err := f.db.QueryRowContext(ctx, `SELECT count(DISTINCT e.operation_id) FROM audit_events e
 JOIN machines m ON m.operation_id=e.operation_id AND m.project_id=e.project_id AND m.id=e.target_id
 WHERE e.action='machine.create' AND e.outcome='accepted'`).Scan(&audited); err != nil || audited != 2 || auditCount(t, f.ctx, f.db) != before+2 {
				t.Fatal("unexpected admission audit records", audited, err)
			}
			if rows := createRows(t, f); rows["machine_incarnations"] != 2 || rows["machine_command_receipts"] != 0 || rows["operation_transitions"] != 0 {
				t.Fatal("unexpected lifecycle evidence", rows)
			}
			assertAdmissionRows(t, f.db, f.ctx, 2)
			assertCapacityInvariant(t, f.db, f.ctx)
			if scenario == cancelWriter || scenario == cancelWaiter {
				checkCanceledPlacementRelease(t, f, got.m, peer, history)
			}
		})
	}
}

// A canceled client's late retry must still name the original placement
// after its slot has been retired and the project has moved to another node.
func checkCanceledPlacementRelease(t *testing.T, f schedulingEnv, a, b Machine, history func(Machine, int64) auth.OperationEventBatch) {
	t.Helper()
	auditSigner(t, f.s)
	certA := deliveryCert(t, f.db, f.ctx, a.NodeID)
	certB := deliveryCert(t, f.db, f.ctx, b.NodeID)
	request := assertPlacementClaim(t, f, a, true, true)
	retirePlacement(t, f, certA, a)
	if _, err := f.db.ExecContext(f.ctx, "UPDATE node_capacities SET maintenance=true WHERE node_id='node-a'"); err != nil {
		t.Fatal(err)
	}
	replace := func() (Machine, bool, error) {
		return f.s.Create(f.ctx, "operator", a.ProjectID, "replacement", f.template.ID)
	}
	if _, _, err := replace(); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("A unavailable and B still occupied", err)
	}
	retirePlacement(t, f, certB, b)
	next, replayed, err := replace()
	if err != nil || replayed || next.NodeID != b.NodeID || next.NodeGenerationSHA256 != b.NodeGenerationSHA256 || next.ID == a.ID || next.OperationID == a.OperationID || next.AssignmentID == a.AssignmentID {
		t.Fatal("wrong replacement placement", next.NodeID, replayed, err)
	}
	original := history(a, -1)
	if !original.Terminal || original.Revision != 1 || len(original.Events) != 2 {
		t.Fatal("incomplete terminal history", original)
	}
	if got, again, err := f.s.Create(f.ctx, "operator", a.ProjectID, "same", f.template.ID); err != nil || !again || !reflect.DeepEqual(got, a) {
		t.Fatal("late retry changed placement", again, err)
	}
	if assertPlacementClaim(t, f, a, false, false) != request || !reflect.DeepEqual(history(a, -1), original) || len(history(a, original.Revision).Events) != 0 {
		t.Fatal("retired placement or event history changed")
	}
	assertPlacementClaim(t, f, b, false, false)
	assertPlacementClaim(t, f, next, true, true)
	if rows := createRows(t, f); rows["machines"] != 3 || rows["machine_incarnations"] != 3 || rows["machine_reservations"] != 3 || rows["operations"] != 5 || rows["machine_command_receipts"] != 2 || rows["operation_transitions"] != 6 || rows["outbox_events"] != 15 {
		t.Fatal("unexpected post-replacement totals", rows)
	}
	assertCapacityInvariant(t, f.db, f.ctx)
}
