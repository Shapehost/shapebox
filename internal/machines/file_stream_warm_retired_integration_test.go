//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestFileTransferWarmCleanupAcrossRetiredAttempt(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	principal, transfer, _ := warmCleanupTransfer(t, s, db, ctx, cert, start)
	failed, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "failed-resume")
	cp, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE resume_operation_id=$1`, failed.OperationID))
	if e != nil {
		t.Fatal(e)
	}
	identity := failed.CheckpointResume.ResumeIdentity()
	expected := checkpoint.Ownership{Version: 1, CheckpointID: cp.ID, ManifestSHA256: cp.SuspendReceipt.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &cp.SuspendReceipt.SourceExit, Resume: &identity}
	if _, e = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	pin := strings.Repeat("e", 64)
	cp, _, e = s.RetireCheckpointResume(ctx, "admin", execProject, start.MachineID, "retire", expected, pin, pin)
	if e != nil {
		t.Fatal(e)
	}
	q, _, e := s.PrepareCheckpointResumeRetirement(ctx, cert, cp.ID, cp.ResumeRetirementCommand.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	prep := hostruntime.CheckpointResumeRetirementPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("e", 32), InventorySHA256: pin, PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeRetirement(ctx, cert, hostruntime.CheckpointResumeRetirementExecution{Command: q.Command, Preparation: prep}); e != nil {
		t.Fatal(e)
	}
	retirement := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: q.Command, FenceSHA256: q.Command.FenceSHA256(), Preparation: prep, QuarantineSHA256: pin, RetainedDiskMiB: 128, CompletedAt: prep.PreparedAt.Add(time.Microsecond)}
	if _, _, e = s.CompleteCheckpointResumeRetirement(ctx, cert, retirement); e != nil {
		t.Fatal(e)
	}
	cp, _, e = s.Resume(ctx, "operator", execProject, start.MachineID, "fresh-retry")
	if e != nil {
		t.Fatal(e)
	}
	current := *cp.ResumeCommand
	if _, e = s.AuthorizeResume(ctx, cert, cp.ID, current.SHA256()); e != nil {
		t.Fatal("fresh retry authorization", e)
	}
	rc := *current.CheckpointResume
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
	if _, e = s.ReleaseFileTransfer(ctx, principal, execProject, start.MachineID, transfer.ID); e != nil {
		t.Fatal(e)
	}
	cleanup, grant, e := s.AuthorizeFileTransfer(ctx, principal, execProject, start.MachineID, transfer.ID, executiongrant.FileStreamReleaseScope, "")
	if e != nil || cleanup.WarmCleanup == nil {
		t.Fatal("legitimate retry cleanup blocked", e)
	}
	w := *cleanup.WarmCleanup
	if len(w.Chain) != 1 || len(w.Chain[0].RetiredAttempts) != 1 || w.Chain[0].RetiredAttempts[0] != retirement.StoreRetirement() || w.Target.StartOperationID != current.OperationID || w.Target.MachineGeneration != start.Generation+2 {
		t.Fatal("retirement bridge lost")
	}
	if executiongrant.VerifyFileStreamWarmFor(s.signer.PublicKey(), grant, executiongrant.FileStreamWarmReleaseScope, w, grant.Payload.IssuedAt) != nil {
		t.Fatal("unsigned retirement proof")
	}
	for _, scope := range []string{executiongrant.FileStreamReadScope, executiongrant.FileStreamWriteScope, executiongrant.FileStreamCommitScope} {
		if _, _, e = s.AuthorizeFileTransfer(ctx, principal, execProject, start.MachineID, transfer.ID, scope, ""); e == nil {
			t.Fatal("old transfer regained data authority")
		}
	}
	if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET resume_receipt=NULL WHERE id=$1`, cp.ID); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.AuthorizeFileTransfer(ctx, principal, execProject, start.MachineID, transfer.ID, executiongrant.FileStreamLookupScope, ""); !errors.Is(e, ErrConflict) {
		t.Fatal("missing completed final resume accepted", e)
	}
	var held bool
	if e = db.QueryRowContext(ctx, `SELECT body->>'phase'='releasing' AND NOT(body ? 'receipt') FROM file_transfers WHERE id=$1`, transfer.ID).Scan(&held); e != nil || !held {
		t.Fatal("grant released transfer hold", e)
	}
	// Typed warm cleanup never creates a second data command.
	if w.Command != *transfer.Command || w.Command.Action != fs.ActionPut {
		t.Fatal("historical command changed")
	}
}
