//go:build integration

package machines

import (
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
)

func TestCheckpointPrelaunchAbortHoldsAndCleanup(t *testing.T) {
	testCheckpointPrelaunchAbort(t, false)
}

func TestCheckpointPrelaunchAbortCommitFailure(t *testing.T) {
	testCheckpointPrelaunchAbort(t, true)
}

func testCheckpointPrelaunchAbort(t *testing.T, inject bool) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, launched := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	q, _, e := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, q.Resume.Manifest.CheckpointID))
	if e != nil {
		t.Fatal(e)
	}
	compat := q.Resume.CurrentCompatibility
	compat.CPUFingerprintSHA256 = strings.Repeat("f", 64)
	refused := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: compat, SourceExit: r.SuspendReceipt.SourceExit, OwnershipRevision: 1, ObservedAt: q.IssuedAt, Classification: hostruntime.CheckpointResumeRefusalClassification}
	if _, _, e = s.ObserveCheckpointRefusal(ctx, cert, refused); e != nil {
		t.Fatal(e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&held); e != nil || !held {
		t.Fatal("diagnosis freed compute", e)
	}
	if _, e = s.AuthorizeResume(ctx, cert, r.ID, current.SHA256()); !errors.Is(e, ErrConflict) {
		t.Fatal("fresh resume authority", e)
	}
	if _, _, err := s.AbortCheckpointResume(ctx, "viewer", execProject, current.MachineID, "viewer"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("viewer abort", err)
	}
	r, _, e = s.AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "cancel")
	if e != nil {
		t.Fatal(e)
	}
	same, replay, e := s.AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "cancel")
	if e != nil || !replay || same.AbortCommand.SHA256() != r.AbortCommand.SHA256() {
		t.Fatal("abort replay", e)
	}
	if ev := wantAudit(t, ctx, db, "checkpoint.resume.abort", "operator", execProject, current.MachineID, r.AbortCommand.OperationID); ev.Outcome != "accepted" || detail(ev, "checkpoint_id") != r.ID {
		t.Fatal("abort event", ev)
	}
	if _, e = s.AuthorizeCheckpointAbort(ctx, cert, r.ID, r.AbortCommand.SHA256()); e != nil {
		t.Fatal(e)
	}
	result := hostruntime.CheckpointAbortResult{Version: 1, Command: *r.AbortCommand, FenceSHA256: r.AbortCommand.FenceSHA256(), SourceExit: refused.SourceExit, OwnershipRevision: 1, CompletedAt: r.AbortCommand.IssuedAt}
	bad := result
	bad.FenceSHA256 = strings.Repeat("0", 64)
	if _, _, err := s.CompleteCheckpointAbort(ctx, cert, bad); err == nil {
		t.Fatal("forged fence accepted")
	}
	confirmed := checkpointReleaseCommit(t, ctx, s, inject, result.Command.OperationID, func(store *Store) (CheckpointOperation, bool, error) {
		return store.CompleteCheckpointAbort(ctx, cert, result)
	})
	if !sameCheckpointJSON(confirmed.AbortReceipt, result) {
		t.Fatal("confirmed abort receipt changed")
	}
	if _, replay, e = s.CompleteCheckpointAbort(ctx, cert, result); e != nil || !replay {
		t.Fatal("fence replay", e)
	}
	if _, _, e = s.CompleteResume(ctx, cert, launched); !errors.Is(e, ErrConflict) {
		t.Fatal("late launch after fence", e)
	}
	var generation int64
	var op, desired, observed string
	if e = db.QueryRowContext(ctx, `SELECT generation,current_operation_id,desired_state,observed_state FROM machines WHERE id=$1`, current.MachineID).Scan(&generation, &op, &desired, &observed); e != nil || generation != current.Generation || op != current.OperationID || desired != "suspended" || observed != "resume_refused" {
		t.Fatal("identity rollback", generation, op, desired, observed, e)
	}
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NOT NULL AND released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&held); e != nil || !held {
		t.Fatal("compute not released/disk released", e)
	}
	if _, _, e = s.Resume(ctx, "operator", execProject, current.MachineID, "retry"); !errors.Is(e, ErrConflict) {
		t.Fatal("implicit warm retry", e)
	}
	cleanup, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "delete")
	if e != nil {
		t.Fatal(e)
	}
	c := *cleanup.CleanupCommand
	if c.Abort == nil || c.StartOperationID != start.OperationID || c.StartCommandSHA256 != start.SHA256() {
		t.Fatal("false cleanup source")
	}
	terminal := hostruntime.CheckpointCleanupResult{Version: 1, Command: c, ArtifactsRemoved: true, CompletedAt: result.CompletedAt, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.StartOperationID, CommandSHA256: c.StartCommandSHA256, DeleteOperationID: c.OperationID, ProfileSHA256: c.ProfileSHA256, DeletedAt: result.CompletedAt, RuntimeStopped: true, DisksRemoved: true}}
	if _, _, e = s.CompleteCheckpointCleanup(ctx, cert, terminal); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT observed_state FROM machines WHERE id=$1`, current.MachineID).Scan(&observed); e != nil || observed != "deleted" {
		t.Fatal(observed, e)
	}
	checkpointDeletedMachine(t, ctx, db, current.MachineID, current.OperationID, c.OperationID)
}

func TestCheckpointPrelaunchClaimWinsAbort(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	current, launched := warmCleanupResumeAttempt(t, s, ctx, cert, start, "attempt")
	q, _, e := s.CheckpointRefusalProbe(ctx, cert, current.OperationID, current.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	r, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, q.Resume.Manifest.CheckpointID))
	if e != nil {
		t.Fatal(e)
	}
	compat := q.Resume.CurrentCompatibility
	compat.CPUFingerprintSHA256 = strings.Repeat("f", 64)
	refused := hostruntime.CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: compat, SourceExit: r.SuspendReceipt.SourceExit, OwnershipRevision: 1, ObservedAt: q.IssuedAt, Classification: hostruntime.CheckpointResumeRefusalClassification}
	if _, _, e = s.ObserveCheckpointRefusal(ctx, cert, refused); e != nil {
		t.Fatal(e)
	}
	r, _, e = s.AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "cancel")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CompleteResume(ctx, cert, launched); e != nil {
		t.Fatal("claim winner receipt", e)
	}
	result := hostruntime.CheckpointAbortResult{Version: 1, Command: *r.AbortCommand, FenceSHA256: r.AbortCommand.FenceSHA256(), SourceExit: refused.SourceExit, OwnershipRevision: 1, CompletedAt: r.AbortCommand.IssuedAt}
	if _, _, e = s.CompleteCheckpointAbort(ctx, cert, result); !errors.Is(e, ErrConflict) {
		t.Fatal("late fence", e)
	}
	var status string
	if e = db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1`, r.AbortCommand.OperationID).Scan(&status); e != nil || status != "failed" {
		t.Fatal(status, e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT compute_released_at IS NULL FROM machine_reservations WHERE machine_id=$1`, current.MachineID).Scan(&held); e != nil || !held {
		t.Fatal("running compute freed", e)
	}
	same, replay, e := s.AbortCheckpointResume(ctx, "operator", execProject, current.MachineID, "cancel")
	if e != nil || !replay || same.AbortCommand.SHA256() != r.AbortCommand.SHA256() {
		t.Fatal("failed abort replay", e)
	}
}
