//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

// LNX-17, control plane only. Node B loses its heartbeat and A becomes
// available. An interrupted transaction can retry on A. A committed request
// remains B's even after a lost response. Only verified cleanup and deletion
// permit a fresh admission under the project's machine or disk quota.
func TestInterruptedCreateAcrossNodes(t *testing.T) {
	for _, tc := range []struct {
		window   string
		diskOnly bool
	}{
		{"before commit", false}, {"before ack", false}, {"after ack", false},
		{"before ack", true}, {"after ack", true},
	} {
		window, label := tc.window, tc.window
		if tc.diskOnly {
			label += " disk quota"
		}
		t.Run(label, func(t *testing.T) {
			f := schedulingFixture(t)
			auditSigner(t, f.s)
			f.capacity(t, "node-a", 1)
			f.node(t, "node-b", "b1", 1)
			requalify(t, f.ctx, f.db, "node-b", qualificationtest.Requalification{Generation: "repeat('b',64)"})
			a, b := deliveryCert(t, f.db, f.ctx, "node-a"), deliveryCert(t, f.db, f.ctx, "node-b")
			events := placementHistory(t, f)
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := f.db.ExecContext(f.ctx, q, args...); err != nil {
					t.Fatal(err)
				}
			}
			ready := func(id string) {
				t.Helper()
				exec(`UPDATE nodes SET last_heartbeat_at=clock_timestamp()-CASE WHEN id=$1 THEN interval '0' ELSE interval '1 day' END`, id)
			}
			exec(`UPDATE nodes SET reported_generation=repeat('b',64) WHERE id='node-b'`)
			ready("node-b")
			quota := Quota{Pool: "lab", Machines: 1, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}
			if tc.diskOnly {
				quota.Machines, quota.DiskMiB = 2, slotMiB
			}
			if err := f.s.ConfigureQuota(f.ctx, "admin", "project", quota); err != nil {
				t.Fatal(err)
			}
			create := func(key string) (Machine, bool, error) {
				return f.s.Create(f.ctx, "operator", "project", key, f.template.ID)
			}
			replay := func(key string, m Machine) {
				t.Helper()
				if got, again, err := create(key); err != nil || !again || !reflect.DeepEqual(got, m) {
					t.Fatal("request changed assignment", got, again, err)
				}
			}
			if window == "before commit" {
				// Reject only the outbox insert naming B. Seeing this exact error
				// distinguishes a transaction rollback from an early placement refusal.
				exec(`CREATE FUNCTION interrupt_b() RETURNS trigger LANGUAGE plpgsql AS $$
     BEGIN IF NEW.payload->>'node_id'='node-b' THEN RAISE EXCEPTION 'interrupted B' USING ERRCODE='P1701'; END IF; RETURN NEW; END$$`)
				exec(`CREATE TRIGGER interrupt_b BEFORE INSERT ON outbox_events FOR EACH ROW EXECUTE FUNCTION interrupt_b()`)
				var pg *pgconn.PgError
				if _, again, err := create("original"); again || !errors.As(err, &pg) || pg.Code != "P1701" {
					t.Fatal("did not interrupt B at the outbox", again, err)
				}
				for table, n := range createRows(t, f) {
					if n != 0 {
						t.Fatal("partial admission", table, n)
					}
				}
				ready("node-a")
				m, again, err := create("original")
				if err != nil || again || m.NodeID != "node-a" || m.NodeGenerationSHA256 != strings.Repeat("d", 64) {
					t.Fatal("fresh A admission", m, again, err)
				}
				replay("original", m)
				ready("node-b")
				if cmd, err := f.s.NextCommand(f.ctx, b); err != nil || cmd != nil {
					t.Fatal("rolled-back command on B", cmd, err)
				}
				replay("original", m)
				assertPlacementClaim(t, f, m, true, true)
				assertAdmissionRows(t, f.db, f.ctx, 1)
				assertCapacityInvariant(t, f.db, f.ctx)
				return
			}
			first, again, err := create("original")
			if err != nil || again || first.NodeID != "node-b" || first.NodeGenerationSHA256 != strings.Repeat("b", 64) {
				t.Fatal(first, again, err)
			}
			cmd, err := f.s.NextCommand(f.ctx, b)
			if err != nil || cmd == nil || cmd.OperationID != first.OperationID {
				t.Fatal("B delivery", cmd, err)
			}
			ack := func() {
				t.Helper()
				if _, err := f.s.AckCommand(f.ctx, b, cmd.OperationID, cmd.SHA256()); err != nil {
					t.Fatal(err)
				}
			}
			if window == "after ack" {
				ack()
			}
			originalEvent := assertPlacementClaim(t, f, first, true, true)
			initial := events(first, -1)
			ready("node-a")
			replay("original", first)
			if next, err := f.s.NextCommand(f.ctx, a); err != nil || next != nil {
				t.Fatal("A received uncertain command", next, err)
			}
			if _, err := f.s.AckCommand(f.ctx, a, cmd.OperationID, cmd.SHA256()); err == nil {
				t.Fatal("foreign acknowledgement")
			}
			stopped := runtimeReport(*cmd, "stopped", false)
			if _, _, err := f.s.ObserveRuntime(f.ctx, a, stopped); err == nil {
				t.Fatal("foreign cleanup")
			}
			blocked := func() {
				t.Helper()
				if _, again, err := create("replacement"); again || !errors.Is(err, ErrQuotaExceeded) {
					t.Fatal("premature replacement", again, err)
				}
			}
			blocked()
			assertPlacementClaim(t, f, first, true, true)
			if !reflect.DeepEqual(events(first, -1), initial) {
				t.Fatal("outage changed operation history")
			}
			ready("node-b")
			next, err := f.s.NextCommand(f.ctx, b)
			if err != nil {
				t.Fatal(err)
			}
			if window == "before ack" {
				if next == nil || next.SHA256() != cmd.SHA256() {
					t.Fatal("B redelivery changed")
				}
				ack()
			} else if next != nil {
				t.Fatal("acknowledged command redelivered")
			}
			if obs, again, err := f.s.ObserveRuntime(f.ctx, b, stopped); err != nil || again || !obs.Applied {
				t.Fatal(obs, again, err)
			}
			assertPlacementClaim(t, f, first, false, true)
			deletion, again, err := f.s.Delete(f.ctx, "operator", "project", first.ID, "delete-b")
			if err != nil || again {
				t.Fatal(err)
			}
			if _, err = f.s.AuthorizeDelete(f.ctx, b, cmd.OperationID, cmd.SHA256()); err != nil {
				t.Fatal(err)
			}
			receipt := deleteReceipt(*cmd, deletion, stopped)
			if _, _, err = f.s.CompleteDelete(f.ctx, a, receipt); err == nil {
				t.Fatal("foreign deletion")
			}
			// A is ready for the replacement when B's receipt arrives. Force
			// rollback after the release, transitions and outbox writes but
			// before commit. Neither the caller nor A may see a release.
			ready("node-a")
			before := createRows(t, f)
			audits := auditCount(t, f.ctx, f.db)
			deleteOp := Machine{ProjectID: first.ProjectID, OperationID: deletion.OperationID}
			pending := events(deleteOp, -1)
			if pending.Terminal || pending.Revision != 0 || len(pending.Events) != 1 {
				t.Fatal("expected pending delete", pending)
			}
			err = withHeldHead(t, f.ctx, f.db, func() error {
				result, replayed, err := f.s.CompleteDelete(f.ctx, b, receipt)
				if replayed || result != (DeletionCompletion{}) {
					t.Errorf("uncommitted completion returned: replay=%v released=%v", replayed, result.ResourcesReleased)
				}
				return err
			})
			if !errors.Is(err, audit.ErrHeadBusy) {
				t.Fatal("did not interrupt completion at audit head", err)
			}
			blocked()
			if !reflect.DeepEqual(createRows(t, f), before) || !reflect.DeepEqual(events(deleteOp, -1), pending) {
				t.Fatal("rolled-back deletion changed durable rows or cursor")
			}
			unchanged(t, f.ctx, f.db, audits, "rolled-back deletion")
			assertPlacementClaim(t, f, first, false, true)
			assertCapacityInvariant(t, f.db, f.ctx)
			// A separate transaction must still see B's disk charge even
			// after the successful retry has written the release on B.
			done, again, err := gateInterruptedDelete(t, f, first.ID, func(ctx context.Context) (DeletionCompletion, bool, error) {
				return f.s.CompleteDelete(ctx, b, receipt)
			}, func(ctx context.Context) {
				claim, replayed, err := f.s.Create(ctx, "operator", "project", "replacement", f.template.ID)
				if !errors.Is(err, ErrQuotaExceeded) || replayed || !reflect.DeepEqual(claim, Machine{}) {
					t.Fatal("replacement saw uncommitted release", claim, replayed, err)
				}
				if !reflect.DeepEqual(createRows(t, f), before) || !reflect.DeepEqual(events(deleteOp, -1), pending) ||
					len(events(deleteOp, pending.Revision).Events) != 0 {
					t.Fatal("uncommitted deletion changed durable rows or cursor")
				}
				if assertPlacementClaim(t, f, first, false, true) != originalEvent {
					t.Fatal("uncommitted deletion changed the original request")
				}
				unchanged(t, ctx, f.db, audits, "pending deletion")
			})
			if err != nil || again || !done.ResourcesReleased {
				t.Fatal(done, again, err)
			}
			settled := events(deleteOp, -1)
			if !settled.Terminal || settled.Revision != 2 || len(settled.Events) != 3 ||
				!reflect.DeepEqual(settled.Events[1:], events(deleteOp, pending.Revision).Events) {
				t.Fatal("delete cursor after retry", settled)
			}
			replacement, again, err := create("replacement")
			if err != nil || again || replacement.NodeID != "node-a" || replacement.NodeGenerationSHA256 != strings.Repeat("d", 64) ||
				replacement.ID == first.ID || replacement.OperationID == first.OperationID || replacement.AssignmentID == first.AssignmentID {
				t.Fatal("replacement on A", replacement, err)
			}
			target, err := f.s.NextCommand(f.ctx, a)
			if err != nil || target == nil || target.OperationID != replacement.OperationID || target.AssignmentID != replacement.AssignmentID || target.NodeGeneration != replacement.NodeGenerationSHA256 {
				t.Fatal(target, err)
			}
			if _, err = f.s.AckCommand(f.ctx, a, target.OperationID, target.SHA256()); err != nil {
				t.Fatal(err)
			}
			running := runtimeReport(*target, "running", true)
			if obs, again, err := f.s.ObserveRuntime(f.ctx, a, running); err != nil || again || !obs.Applied || obs.ObservedState != "running" {
				t.Fatal(obs, again, err)
			}
			// B returns after A has started. Its late traffic cannot change either
			// admission or the replacement's running state.
			exec(`UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id='node-b'`)
			if late, again, err := f.s.CompleteDelete(f.ctx, b, receipt); err != nil || !again || late != done {
				t.Fatal("delete replay", late, again, err)
			}
			if !reflect.DeepEqual(events(deleteOp, -1), settled) {
				t.Fatal("duplicate completion changed delete history")
			}
			wantCompletion(t, f.ctx, f.db, "machine.delete", first.ID, deletion.OperationID, first.NodeID)
			if _, _, err := f.s.ObserveRuntime(f.ctx, b, running); err == nil {
				t.Fatal("B reported for A")
			}
			late := runtimeReport(*cmd, "running", true)
			late.ReportKey = strings.Repeat("4", 32)
			late.Status.StartedAt = stopped.Status.StartedAt
			if obs, again, err := f.s.ObserveRuntime(f.ctx, b, late); err != nil || again || obs.Applied || obs.ReservationsHeld || obs.ObservedState != "deleted" {
				t.Fatal("late source report", obs, again, err)
			}
			replay("original", first)
			replay("replacement", replacement)
			if got := assertPlacementClaim(t, f, first, false, false); got != originalEvent {
				t.Fatal("original request changed")
			}
			if got := assertPlacementClaim(t, f, replacement, true, true); got == originalEvent {
				t.Fatal("replacement reused request event")
			}
			for _, want := range []struct {
				m                     Machine
				observed, transitions string
				revision              int64
			}{{first, "deleted", "failed", 1}, {replacement, "running", "running,succeeded", 2}} {
				var state, transitions string
				if err := f.db.QueryRowContext(f.ctx, `SELECT m.observed_state,string_agg(t.target_status,',' ORDER BY t.resulting_revision)
      FROM machines m JOIN operation_transitions t ON t.operation_id=m.operation_id
      WHERE m.id=$1 GROUP BY m.observed_state`, want.m.ID).Scan(&state, &transitions); err != nil || state != want.observed || transitions != want.transitions {
					t.Fatal("unexpected state after late traffic", state, transitions, err)
				}
				history := events(want.m, -1)
				if !history.Terminal || history.Revision != want.revision || int64(len(history.Events)) != want.revision+1 {
					t.Fatal("incomplete operation history", history)
				}
				for cursor := int64(0); cursor < want.revision; cursor++ {
					tail := events(want.m, cursor)
					if !tail.Terminal || tail.Revision != want.revision || !reflect.DeepEqual(history.Events[cursor+1:], tail.Events) {
						t.Fatal("cursor replay", history, tail)
					}
				}
			}
			if rows := createRows(t, f); rows["operations"] != 3 || rows["machine_incarnations"] != 2 || rows["machine_reservations"] != 2 || rows["machine_command_receipts"] != 2 {
				t.Fatal(rows)
			}
			assertCapacityInvariant(t, f.db, f.ctx)
		})
	}
}

// Pause the writer after its reservation update. Require the same backend
// to be waiting on our lock before and after the independent observations.
func gateInterruptedDelete(t *testing.T, f schedulingEnv, machine string,
	complete func(context.Context) (DeletionCompletion, bool, error),
	inspect func(context.Context)) (DeletionCompletion, bool, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	if _, err := f.db.ExecContext(ctx, `CREATE FUNCTION hold_delete_release() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.machine_id,0));
  RETURN NEW;
 END$$;
 CREATE TRIGGER hold_delete_release AFTER UPDATE ON machine_reservations
 FOR EACH ROW WHEN (OLD.released_at IS NULL AND NEW.released_at IS NOT NULL)
 EXECUTE FUNCTION hold_delete_release()`); err != nil {
		t.Fatal(err)
	}
	gate, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	defer func() {
		cancel()
		gate.Rollback()
		workers.Wait()
	}()
	var owner int
	if err := gate.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM pg_advisory_xact_lock(hashtextextended($1,0))`, machine).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		result DeletionCompletion
		replay bool
		err    error
	}
	done := make(chan outcome, 1)
	workers.Go(func() {
		result, replay, err := complete(ctx)
		done <- outcome{result, replay, err}
	})
	blocked := func() int {
		t.Helper()
		var pid int
		if err := f.db.QueryRowContext(ctx, `SELECT COALESCE(min(pid),0) FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND wait_event_type='Lock'
 AND wait_event='advisory' AND $1=ANY(pg_blocking_pids(pid))`, owner).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		return pid
	}
	writer := blocked()
	for writer == 0 {
		select {
		case early := <-done:
			t.Fatal("delete returned before reservation wait", early.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
			writer = blocked()
		}
	}
	inspect(ctx)
	if blocked() != writer {
		t.Fatal("delete left the reservation wait before inspection finished")
	}
	if err := gate.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case settled := <-done:
		return settled.result, settled.replay, settled.err
	case <-ctx.Done():
		return DeletionCompletion{}, false, ctx.Err()
	}
}
