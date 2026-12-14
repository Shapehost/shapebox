//go:build integration

package machines

import (
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestCheckpointSuspendFailureCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, _, r, _ := suspendingCheckpoint(t)
	report := suspendReport(r, "snapshot_create", "deadline_exceeded")
	before := suspendLifecycle(t, db, ctx, r.ID)
	var at time.Time
	for _, commit := range []bool{false, true, true} {
		replay, err := unconfirmedRelease(t, ctx, s, commit).RecordCheckpointSuspendFailure(ctx, cert, report)
		checkRecoveryError(t, "record failure", err, replay)
		record, found, err := s.CheckpointSuspendFailureRecord(ctx, r.ID)
		if err != nil || found != commit || (found && (record.Report != report || record.RecordedAt.IsZero())) || (!at.IsZero() && !at.Equal(record.RecordedAt)) {
			t.Fatal("failure persistence", found, err)
		}
		at = record.RecordedAt
	}
	replay, err := s.RecordCheckpointSuspendFailure(ctx, cert, report)
	if err != nil || !replay || suspendLifecycle(t, db, ctx, r.ID) != before {
		t.Fatal("failure replay", err)
	}
}

func TestCheckpointSuspendAbortCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, r, _ := observedFailedSuspend(t, hostruntime.SuspendResiduePausedUnpublished)
	admit := func(store *Store) (CheckpointOperation, bool, error) {
		return store.AbortCheckpointSuspend(ctx, "operator", execProject, r.MachineID, "abort")
	}
	initial := auditCount(t, ctx, db)
	var id string
	for _, commit := range []bool{false, true, true} {
		op, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
		checkRecoveryError(t, "admit abort", err, op, replay)
		var current, state string
		var requested int
		err = db.QueryRowContext(ctx, `SELECT COALESCE(suspend_abort_operation_id,''),state,
 (SELECT count(*) FROM outbox_events WHERE operation_id=c.suspend_abort_operation_id AND event_type='operation.requested')
 FROM machine_checkpoints c WHERE id=$1`, r.ID).Scan(&current, &state, &requested)
		want, n := "suspending", 0
		if commit {
			want, n = "suspend_aborting", 1
		}
		if err != nil || state != want || (current != "") != commit || (id != "" && id != current) || requested != n || auditCount(t, ctx, db) != initial+n {
			t.Fatal("abort admission", state, requested, err)
		}
		id = current
	}
	op, replay, err := admit(s)
	if err != nil || !replay || op.SuspendAbortCommand == nil || op.SuspendAbortCommand.OperationID != id {
		t.Fatal("abort retry", err)
	}
	hash := op.SuspendAbortCommand.SHA256()
	for _, commit := range []bool{false, true} {
		g, err := unconfirmedRelease(t, ctx, s, commit).AuthorizeCheckpointSuspendAbort(ctx, cert, r.ID, hash)
		checkRecoveryError(t, "abort grant", err, g)
	}
	g, err := s.AuthorizeCheckpointSuspendAbort(ctx, cert, r.ID, hash)
	if err != nil || g.Payload.CommandSHA256 != hash || g.Payload.OperationID != id {
		t.Fatal("confirmed abort grant", err)
	}
	report := SuspendAbortRefusalReport{Version: 1, CheckpointID: r.ID, OperationID: id, CommandSHA256: hash, Refusal: SuspendAbortRefusedOwnerLost}
	for _, commit := range []bool{false, true, true} {
		got, replay, err := unconfirmedRelease(t, ctx, s, commit).RefuseCheckpointSuspendAbort(ctx, cert, report)
		checkRecoveryError(t, "abort refusal", err, got, replay)
		var state string
		var held bool
		var transitions, observations int
		err = db.QueryRowContext(ctx, `SELECT c.state,r.released_at IS NULL AND m.released_at IS NULL AND m.compute_released_at IS NULL,
 (SELECT count(*) FROM outbox_events WHERE operation_id=$2 AND event_type='operation.transitioned'),
 (SELECT count(*) FROM outbox_events WHERE event_type='machine.runtime_observed' AND payload->>'checkpoint_id'=c.id)
 FROM machine_checkpoints c JOIN machine_checkpoint_reservations r ON r.checkpoint_id=c.id
 JOIN machine_reservations m ON m.machine_id=c.machine_id WHERE c.id=$1`, r.ID, id).Scan(&state, &held, &transitions, &observations)
		want, n := "suspend_aborting", 0
		if commit {
			want, n = "suspend_recovery_required", 1
		}
		if err != nil || state != want || !held || transitions != n || observations != n {
			t.Fatal("refusal persistence", state, held, transitions, observations, err)
		}
	}
	got, replay, err := s.RefuseCheckpointSuspendAbort(ctx, cert, report)
	if err != nil || !replay || got.SuspendAbortRefusal != report.Refusal {
		t.Fatal("refusal retry", err)
	}
}
