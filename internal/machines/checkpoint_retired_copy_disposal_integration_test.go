//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// TestRetainedRetiredCopyDisposalAfterWarmRetry is the CKP-20 state
// (docs/reports/m5-warm-file-cleanup-2026-11-15.md:75-78): a never-launched
// attempt was retired, the version 2 retry resumed and is live, and the
// historical file-transfer warm cleanup across the retired attempt was
// granted. That cleanup releases nothing for the retained quarantine copy. The
// typed resume disposal (migration 0049) must still admit that exact
// retirement, release its copy budget exactly once and only at the typed
// receipt, and leave the live retry's own copy hold, the checkpoint/source
// budgets and the retirement history the warm cleanup binds unchanged.
func TestRetainedRetiredCopyDisposalAfterWarmRetry(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	principal, transfer, _ := warmCleanupTransfer(t, s, db, ctx, cert, start)
	failed, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "failed-resume")
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	cp := disposalRetireAttempt(t, s, db, ctx, cert, failed, "retire")
	retirementID := cp.ResumeRetirementCommand.OperationID
	var retirement hostruntime.CheckpointResumeRetirementResult
	var raw []byte
	if e := db.QueryRowContext(ctx, `SELECT result FROM checkpoint_resume_retirements WHERE operation_id=$1`, retirementID).Scan(&raw); e != nil || json.Unmarshal(raw, &retirement) != nil || !retirement.ValidFor(retirement.Command) {
		t.Fatal("retirement receipt", e)
	}

	// The fresh version 2 retry resumes and stays live.
	retried, _, e := s.Resume(ctx, "operator", execProject, start.MachineID, "fresh-retry")
	if e != nil {
		t.Fatal(e)
	}
	current := *retried.ResumeCommand
	if _, e = s.AuthorizeResume(ctx, cert, retried.ID, current.SHA256()); e != nil {
		t.Fatal("retry authorization", e)
	}
	rc := *current.CheckpointResume
	if rc.Version != 2 || rc.RetryOwnership == nil || len(rc.RetryOwnership.RetiredAttempts) != 1 {
		t.Fatal("retry is not the version 2 attempt the retired history permits")
	}
	report := runtimeReport(current, "running", true)
	shape := rc.Manifest.Resources
	report.Status.StartedAt = rc.IssuedAt
	report.Status.ProfileSHA256 = rc.ProfileSHA256
	report.Status.RuntimeProfile = &shape
	report.Status.RuntimeProfileSHA256 = shape.SHA256()
	report.Status.GuestBootID = rc.Manifest.Source.GuestBootID
	report.Status.Evidence.GuestBootID = report.Status.GuestBootID
	resumed := hostruntime.ResumeResult{Version: 1, Command: rc, Status: report.Status, Runtime: checkpoint.RuntimeIdentity{OperationID: current.OperationID, CommandSHA256: current.SHA256(), HostBootID: rc.CurrentCompatibility.HostBootID, PID: 200, StartTicks: 2, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: rc.IssuedAt}
	if _, _, e = s.CompleteResume(ctx, cert, resumed); e != nil {
		t.Fatal(e)
	}

	// The historical warm cleanup across the retired attempt.
	if _, e = s.ReleaseFileTransfer(ctx, principal, execProject, start.MachineID, transfer.ID); e != nil {
		t.Fatal(e)
	}
	warm := func(stage string) {
		t.Helper()
		cleanup, grant, e := s.AuthorizeFileTransfer(ctx, principal, execProject, start.MachineID, transfer.ID, executiongrant.FileStreamReleaseScope, "")
		if e != nil || cleanup.WarmCleanup == nil {
			t.Fatal(stage, "warm cleanup across the retired attempt", e)
		}
		w := *cleanup.WarmCleanup
		if len(w.Chain) != 1 || len(w.Chain[0].RetiredAttempts) != 1 || w.Chain[0].RetiredAttempts[0] != retirement.StoreRetirement() || w.Target.StartOperationID != current.OperationID {
			t.Fatal(stage, "retirement bridge changed")
		}
		if executiongrant.VerifyFileStreamWarmFor(s.signer.PublicKey(), grant, executiongrant.FileStreamWarmReleaseScope, w, grant.Payload.IssuedAt) != nil {
			t.Fatal(stage, "unsigned retirement proof")
		}
	}
	warm("before disposal")

	budget := failed.Template.MemoryMiB + failed.Template.DiskMiB + 64
	usageDisk := func() int64 {
		t.Helper()
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		u, e := usage(ctx, tx, "project_id", execProject)
		if e != nil {
			t.Fatal(e)
		}
		return u.DiskMiB
	}
	checkpointHeld := func() int64 {
		t.Helper()
		var held int64
		if e := db.QueryRowContext(ctx, `SELECT disk_mib FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 AND released_at IS NULL`, cp.ID).Scan(&held); e != nil {
			t.Fatal(e)
		}
		return held
	}
	retryHeld := func() int64 {
		t.Helper()
		var held int64
		if e := db.QueryRowContext(ctx, `SELECT additional_disk_mib FROM checkpoint_resume_attempts a WHERE operation_id=$1 AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases x WHERE x.resume_operation_id=a.operation_id)`, current.OperationID).Scan(&held); e != nil {
			t.Fatal("live retry copy hold", e)
		}
		return held
	}
	// The warm cleanup released nothing: the retained copy is still one of
	// the three checkpoint budgets and the live retry holds its own copy.
	if checkpointHeld() != 3*budget || retryHeld() != budget {
		t.Fatal("warm cleanup changed the copy holds", checkpointHeld(), retryHeld())
	}
	before := usageDisk()

	// The live retry is not a retirement and has no disposal authority.
	if _, _, e = s.DisposeCheckpointResume(ctx, "admin", execProject, start.MachineID, "live-retry", current.OperationID); e == nil {
		t.Fatal("live retry admitted as a retired copy")
	}
	disposal, replay, e := s.DisposeCheckpointResume(ctx, "admin", execProject, start.MachineID, "dispose", retirementID)
	if e != nil || replay || disposal.ReservationKind != "checkpoint_initial" || disposal.CopyDiskMiB != budget || disposal.ResumeOperationID != failed.OperationID {
		t.Fatal("retained retired copy not admitted", disposal.ReservationKind, e)
	}
	if _, _, e = s.DisposeCheckpointResume(ctx, "admin", execProject, start.MachineID, "dispose-again", retirementID); !errors.Is(e, ErrConflict) {
		t.Fatal("second disposal of the same retirement admitted", e)
	}
	next, e := s.NextCheckpointResumeDisposal(ctx, cert)
	if e != nil || next == nil || next.OperationID != disposal.OperationID {
		t.Fatal("delivery", e)
	}
	q, _, e := s.PrepareCheckpointResumeDisposal(ctx, cert, disposal.OperationID, disposal.Command.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	prep := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("c", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeDisposal(ctx, cert, hostruntime.CheckpointResumeDisposalExecution{Command: q.Command, Preparation: prep}); e != nil {
		t.Fatal(e)
	}
	if usageDisk() != before || checkpointHeld() != 3*budget {
		t.Fatal("hold released before the typed receipt")
	}
	result := hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: q.Command, Preparation: prep, QuarantineSHA256: q.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: budget, CompletedAt: prep.PreparedAt.Add(time.Microsecond)}
	partial := result
	partial.ObjectsRemoved = false
	if _, _, e = s.CompleteCheckpointResumeDisposal(ctx, cert, partial); e == nil {
		t.Fatal("partial deletion accepted")
	}
	wider := result
	wider.ReleasedCopyDiskMiB = 2 * budget
	if _, _, e = s.CompleteCheckpointResumeDisposal(ctx, cert, wider); e == nil {
		t.Fatal("wider release accepted")
	}
	if usageDisk() != before {
		t.Fatal("refused result released hold")
	}
	if _, replay, e = s.CompleteCheckpointResumeDisposal(ctx, cert, result); e != nil || replay {
		t.Fatal("completion", e)
	}
	if _, replay, e = s.CompleteCheckpointResumeDisposal(ctx, cert, result); e != nil || !replay {
		t.Fatal("completion replay", e)
	}
	if usageDisk() != before-budget {
		t.Fatal("retained copy not released exactly once", before, usageDisk())
	}
	if checkpointHeld() != 2*budget || retryHeld() != budget {
		t.Fatal("disposal changed checkpoint/source budgets or the live retry's copy", checkpointHeld(), retryHeld())
	}
	if next, e = s.NextCheckpointResumeDisposal(ctx, cert); e != nil || next != nil {
		t.Fatal("completed disposal still queued", e)
	}
	// The retirement history the warm cleanup binds is unchanged.
	warm("after disposal")
	var live bool
	if e = db.QueryRowContext(ctx, `SELECT resume_operation_id=$2 AND resume_receipt IS NOT NULL FROM machine_checkpoints WHERE id=$1`, cp.ID, current.OperationID).Scan(&live); e != nil || !live {
		t.Fatal("disposal changed the live retry's checkpoint pointer", e)
	}
}
