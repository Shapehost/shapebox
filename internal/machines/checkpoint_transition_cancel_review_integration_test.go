//go:build integration

package machines

import (
	"testing"
)

// TestTransitionCancelLeavesReplayAndIncompleteAttempt pins two G12 (frozen
// REV_S review) observations about what a G18 cancellation leaves behind.
// Neither is a safety defect; both fail closed.
//
//  1. A replay of the original admission request (same idempotency key and
//     preparation) after the cancellation returns the canceled command as an
//     ordinary replayed admission, with no error and no cancellation signal.
//     The node launch endpoints still answer that command with
//     transition_canceled, and the G14 driver refuses a replayed admission.
//  2. The canceled attempt keeps completed_at NULL for ever (0068 refuses a
//     result), so teardown r4's predicate for transition_attempts_incomplete
//     (internal/m3teardown/m5_host.go, copied verbatim below) counts it as an
//     open attempt after the machine is otherwise settled.
func TestTransitionCancelLeavesReplayAndIncompleteAttempt(t *testing.T) {
	f := newCancelFixture(t)
	c := f.r.Command
	if _, _, err := f.cancel("cancel", f.request()); err != nil {
		t.Fatal("cancel", err)
	}
	var prep string
	if e := f.db.QueryRowContext(f.ctx, `SELECT preparation_id FROM checkpoint_transition_attempts WHERE operation_id=$1`, c.OperationID).Scan(&prep); e != nil {
		t.Fatal(e)
	}
	again, replay, err := admitTransitionTest(f.ctx, f.s, f.db, c.MachineID, "admit", prep)
	if err != nil || !replay || again.Command.SHA256() != c.SHA256() || again.Result != nil {
		t.Fatal("admission replay after cancellation", err, replay)
	}
	_, err = f.s.SelectCheckpointTransition(f.ctx, f.cert, f.r.CheckpointID, again.Command.SHA256())
	wantTransitionReason(t, "select of the replayed command", err, TransitionCanceled)

	// r4 (m5_host.go transitionQuery): 'transition_attempts_incomplete'.
	if n := f.count(t, `SELECT count(*) FROM checkpoint_transition_attempts WHERE completed_at IS NULL`); n != 1 {
		t.Fatal("r4 incomplete-attempt count after a cancellation", n)
	}
	if n := f.count(t, `SELECT count(*) FROM checkpoint_transition_attempts t WHERE completed_at IS NULL AND NOT EXISTS(SELECT 1 FROM checkpoint_transition_cancellations x WHERE x.resume_operation_id=t.operation_id)`); n != 0 {
		t.Fatal("cancellation-aware count", n)
	}
}
