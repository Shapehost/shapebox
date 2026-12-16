//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

// The first requester sees the same commit error whether its transaction
// committed or rolled back. The competing action must follow durable state.
func TestCheckpointResumeDeleteCommitRace(t *testing.T) {
	for _, first := range []string{"resume", "delete"} {
		for _, outcome := range []string{"rollback", "lost_ack"} {
			t.Run(first+"_first/"+outcome, func(t *testing.T) {
				s, db, parent, cert, source, _ := execStoreFixture(t)
				machine := source.MachineID
				cp, _, err := s.Suspend(parent, "operator", execProject, machine, "suspend")
				if err != nil {
					t.Fatal(err)
				}
				_, receipt := auditDiscover(t, s, parent, cert, source, cp)
				if _, _, err = s.CompleteSuspend(parent, cert, receipt); err != nil {
					t.Fatal(err)
				}
				before := auditCount(t, parent, db)
				ctx, cancel := context.WithTimeout(parent, 10*time.Second)
				defer cancel()
				// Hold the checkpoint after the first request takes quota,
				// node and machine locks. Observe both lock waits before release.
				gate, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer gate.Rollback()
				var pid int
				if err := gate.QueryRowContext(ctx, "SELECT pg_backend_pid() FROM machine_checkpoints WHERE id=$1 FOR UPDATE", cp.ID).Scan(&pid); err != nil {
					t.Fatal(err)
				}
				admit := func(store *Store, action string) (r checkpointAdmissionResult) {
					if action == "resume" {
						r.op, r.replay, r.err = store.Resume(ctx, "operator", execProject, machine, action)
					} else {
						r.op, r.replay, r.err = store.DeleteCheckpointMachine(ctx, "operator", execProject, machine, action)
					}
					return r
				}
				second := "resume"
				if first == "resume" {
					second = "delete"
				}
				committed := outcome == "lost_ack"
				winner, got := raceCheckpointAdmissions(t, ctx, s, gate, pid, first, second, committed, admit)
				if got.err != nil || !got.replay || got.op.ID != cp.ID {
					t.Fatal("winning retry did not replay the same checkpoint", got.err)
				}
				var operation string
				wantGeneration, wantAttempts := source.Generation, 0
				if winner == "resume" {
					c := got.op.ResumeCommand
					if c == nil || !c.Valid() || c.CheckpointResume == nil || got.op.CleanupCommand != nil ||
						c.CheckpointResume.Manifest.CheckpointID != cp.ID || c.CheckpointResume.Manifest.SHA256() != receipt.Manifest.SHA256() {
						t.Fatal("unexpected resume binding")
					}
					operation = c.OperationID
					wantGeneration++
					wantAttempts++
				} else {
					c := got.op.CleanupCommand
					if c == nil || !c.Valid() || got.op.ResumeCommand != nil || len(c.Checkpoints) != 1 ||
						c.Checkpoints[0].CheckpointID != cp.ID || c.Checkpoints[0].ManifestSHA256 != receipt.Manifest.SHA256() {
						t.Fatal("unexpected cleanup binding")
					}
					operation = c.OperationID
				}
				var ok bool
				err = db.QueryRowContext(ctx, `SELECT m.generation=$2 AND
 ((c.state='resuming' AND m.desired_state='running' AND m.observed_state='resuming'
   AND m.current_operation_id=c.resume_operation_id AND c.resume_operation_id=$3 AND c.cleanup_operation_id IS NULL AND r.compute_released_at IS NULL)
 OR (c.state='cleaning' AND m.desired_state='deleted' AND m.observed_state='suspended'
   AND m.current_operation_id=$4 AND c.cleanup_operation_id=$3 AND c.resume_operation_id IS NULL AND r.compute_released_at IS NOT NULL))
 AND r.released_at IS NULL AND r.disk_released_at IS NULL
 AND (SELECT count(*) FROM machine_checkpoint_reservations WHERE checkpoint_id=c.id AND released_at IS NULL)=1
 AND (SELECT count(*) FROM checkpoint_resume_attempts WHERE checkpoint_id=c.id)=$5
 AND (SELECT count(*) FROM operations WHERE action IN ('machine.resume','machine.checkpoint.delete'))=1
 AND (SELECT count(*) FROM outbox_events WHERE operation_id=$3 AND event_type='operation.requested'
      AND payload=COALESCE(c.resume_command,c.cleanup_command))=1
 FROM machine_checkpoints c JOIN machines m ON m.id=c.machine_id JOIN machine_reservations r ON r.machine_id=m.id
 WHERE c.id=$1`, cp.ID, wantGeneration, operation, source.OperationID, wantAttempts).Scan(&ok)
				if err != nil || !ok || auditCount(t, ctx, db) != before+1 {
					t.Fatal("inconsistent checkpoint generation, holds or admission records", err)
				}
			})
		}
	}
}

type checkpointAdmissionResult struct {
	op     CheckpointOperation
	replay bool
	err    error
}

// Hold the first admission at the caller's row lock and wait for the second
// to block on the first. Only the first admission loses its commit response.
// Return the durable winner and its replay for command-specific checks.
func raceCheckpointAdmissions(t *testing.T, ctx context.Context, s *Store, gate *sql.Tx, pid int,
	first, second string, committed bool, admit func(*Store, string) checkpointAdmissionResult,
) (string, checkpointAdmissionResult) {
	t.Helper()
	start := func(store *Store, action string, blocker int) (<-chan checkpointAdmissionResult, int) {
		t.Helper()
		done := make(chan checkpointAdmissionResult, 1)
		go func() { done <- admit(store, action) }()
		for {
			var waiter int
			if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(min(pid),0) FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))`, blocker).Scan(&waiter); err != nil {
				t.Fatal(err)
			}
			if waiter != 0 {
				return done, waiter
			}
			select {
			case r := <-done:
				t.Fatalf("%s returned before lock wait: %v", action, r.err)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	a, holder := start(unconfirmedRelease(t, ctx, s, committed), first, pid)
	b, _ := start(s, second, holder)
	if err := gate.Rollback(); err != nil {
		t.Fatal(err)
	}
	one, two := <-a, <-b
	checkRecoveryError(t, first, one.err, one.op, one.replay)
	winner, loser := second, first
	if committed {
		winner, loser = first, second
		if !errors.Is(two.err, ErrConflict) || two.replay || two.op.ID != "" {
			t.Fatal("waiting action after lost acknowledgement", two.err)
		}
	} else if two.err != nil || two.replay || two.op.ID == "" {
		t.Fatal("waiting action after rollback", two.err)
	}
	if r := admit(s, loser); !errors.Is(r.err, ErrConflict) || r.replay || r.op.ID != "" {
		t.Fatal("losing retry admitted", r.err)
	}
	retry := admit(s, winner)
	if !committed && retry.op.ID != two.op.ID {
		t.Fatal("waiting request changed checkpoint on replay")
	}
	return winner, retry
}
