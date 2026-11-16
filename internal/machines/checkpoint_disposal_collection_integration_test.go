//go:build integration

package machines

import (
	"errors"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func TestResumeDisposalHistoricalCollection(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	failed, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "failed")
	cp := disposalRetireAttempt(t, s, db, ctx, cert, failed, "retire")
	retirement := *cp.ResumeRetirementReceipt
	retry, _, e := s.Resume(ctx, "operator", execProject, start.MachineID, "retry")
	if e != nil {
		t.Fatal(e)
	}
	current := *retry.ResumeCommand
	if _, e = s.AuthorizeResume(ctx, cert, cp.ID, current.SHA256()); e != nil {
		t.Fatal(e)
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
	successor, successorReceipt := collectionResumeAttempt(t, s, ctx, cert, current, "successor", &resumed)
	if _, _, e = s.CompleteResume(ctx, cert, successorReceipt); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CollectCheckpoint(ctx, "operator", execProject, cp.ID, "missing-disposal"); !errors.Is(e, ErrConflict) {
		t.Fatal("collection ignored retained copy", e)
	}
	d, _, e := s.DisposeCheckpointResume(ctx, "admin", execProject, start.MachineID, "dispose", retirement.Command.OperationID)
	if e != nil {
		t.Fatal(e)
	}
	q, _, e := s.PrepareCheckpointResumeDisposal(ctx, cert, d.OperationID, d.Command.SHA256())
	if e != nil {
		t.Fatal(e)
	}
	p := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("c", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	if _, e = s.AuthorizeCheckpointResumeDisposal(ctx, cert, hostruntime.CheckpointResumeDisposalExecution{Command: q.Command, Preparation: p}); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CollectCheckpoint(ctx, "operator", execProject, cp.ID, "nonterminal-disposal"); !errors.Is(e, ErrConflict) {
		t.Fatal("collection accepted disposal authorization", e)
	}
	dr := hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: q.Command, Preparation: p, QuarantineSHA256: q.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: d.CopyDiskMiB, CompletedAt: p.PreparedAt.Add(time.Microsecond)}
	if _, _, e = s.CompleteCheckpointResumeDisposal(ctx, cert, dr); e != nil {
		t.Fatal(e)
	}
	collect, _, e := s.CollectCheckpoint(ctx, "operator", execProject, cp.ID, "collect")
	if e != nil || collect.CollectCommand == nil {
		t.Fatal("disposed collection", e)
	}
	c := *collect.CollectCommand
	if c.Version != 2 || len(c.ResumeDisposals) != 1 || c.ResumeDisposals[0] != dr.StoreDisposal() {
		t.Fatal("collection omitted exact disposal proof")
	}
	if _, e = s.AuthorizeCheckpointCollect(ctx, cert, cp.ID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	owner := *c.Resume.Command.RetryOwnership
	identity := c.Resume.Command.ResumeIdentity()
	owner.Resume = &identity
	owner.Runtime = &c.Resume.Runtime
	owner.ResumeExit = &c.Successor.SourceExit
	owner.Phase = "retired"
	owner.Revision += 4
	now := time.Now().UTC()
	result := hostruntime.CheckpointCollectResult{Version: 1, Command: c, Collection: checkpoint.CollectionReceipt{Version: 2, Manifest: c.Target.Manifest, Ownership: owner, ResumeDisposals: c.ResumeDisposals, CollectedAt: now}, CompletedAt: now, ArtifactsRemoved: true, BackingRemoved: true}
	if !result.ValidFor(c) {
		t.Fatal("invalid version two collection fixture")
	}
	assertHeld := func(want int) {
		t.Helper()
		var held int
		if e := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id=$1 AND r.released_at IS NULL`, start.MachineID).Scan(&held); e != nil || held != want {
			t.Fatal("checkpoint holds", held, e)
		}
		var op, state string
		if e := db.QueryRowContext(ctx, `SELECT current_operation_id,observed_state FROM machines WHERE id=$1`, start.MachineID).Scan(&op, &state); e != nil || op != successor.OperationID || state != "running" {
			t.Fatal("successor changed", e)
		}
	}
	assertHeld(2)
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
	before := usageDisk()
	bad := result
	bad.Collection.ResumeDisposals = nil
	if _, _, e = s.CompleteCheckpointCollect(ctx, cert, bad); !errors.Is(e, ErrInvalid) {
		t.Fatal("missing collection proof accepted", e)
	}
	assertHeld(2)
	if _, _, e = s.CompleteCheckpointCollect(ctx, cert, result); e != nil {
		t.Fatal(e)
	}
	if _, replay, e := s.CompleteCheckpointCollect(ctx, cert, result); e != nil || !replay {
		t.Fatal("collection replay", e)
	}
	assertHeld(1)
	if usageDisk() != before-3*d.CopyDiskMiB {
		t.Fatal("collection did not release exactly checkpoint/source and successful retry copy budgets")
	}
	var released int64
	if e := db.QueryRowContext(ctx, `SELECT copy_disk_mib FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$1 AND release_operation_id=$2`, current.OperationID, c.OperationID).Scan(&released); e != nil || released != d.CopyDiskMiB {
		t.Fatal("missing successful copy release proof", e)
	}
	if _, e := db.ExecContext(ctx, `DELETE FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$1`, current.OperationID); e == nil {
		t.Fatal("mutable release evidence")
	}
}
