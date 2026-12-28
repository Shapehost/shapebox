//go:build integration

package machines

import (
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestCheckpointDeleteCommitConfirmation(t *testing.T) {
	for _, kind := range []string{"suspended", "damaged"} {
		t.Run(kind, func(t *testing.T) {
			s, db, ctx, cert, start, _ := execStoreFixture(t)
			if kind == "damaged" {
				c, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "damaged")
				damageFenceCapable(t, ctx, db, c.NodeID, true)
				recordDamage(t, s, db, ctx, cert, c, "d4")
				if _, _, err := s.FenceCheckpointDamage(ctx, "operator", execProject, c.MachineID, "fence"); err != nil {
					t.Fatal(err)
				}
				completeDamageFence(t, s, ctx, cert, false)
			} else {
				cp, _, err := s.Suspend(ctx, "operator", execProject, start.MachineID, "suspend")
				if err != nil {
					t.Fatal(err)
				}
				_, result := auditDiscover(t, s, ctx, cert, start, cp)
				if _, _, err = s.CompleteSuspend(ctx, cert, result); err != nil {
					t.Fatal(err)
				}
			}
			admit := func(store *Store) (CheckpointOperation, bool, error) {
				return store.DeleteCheckpointMachine(ctx, "operator", execProject, start.MachineID, "delete")
			}
			var operation string
			initial := auditCount(t, ctx, db)
			for _, commit := range []bool{false, true, true} {
				got, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
				checkRecoveryError(t, "delete", err, got, replay)
				var id string
				var requested, held int
				err = db.QueryRowContext(ctx, `SELECT COALESCE((SELECT id FROM operations WHERE action='machine.checkpoint.delete' AND idempotency_key='delete'),''),
 (SELECT count(*) FROM outbox_events e JOIN operations o ON e.operation_id=o.id WHERE o.action='machine.checkpoint.delete' AND event_type='operation.requested'),
 (SELECT count(*) FROM machine_checkpoint_reservations WHERE released_at IS NULL)`).Scan(&id, &requested, &held)
				n := 0
				if commit {
					n = 1
				}
				if err != nil || (id != "") != commit || (operation != "" && operation != id) || requested != n || held != 1 || auditCount(t, ctx, db) != initial+n {
					t.Fatal("delete persistence", commit, requested, held, err)
				}
				operation = id
			}
			cp, replay, err := admit(s)
			if err != nil || !replay || cp.AdmissionOperationID != operation {
				t.Fatal("delete replay", err)
			}
			if kind == "damaged" {
				list, err := s.List(ctx, "operator", execProject)
				if err != nil || len(list) != 1 || list[0].CheckpointDamage == nil || list[0].CheckpointDamage.QuotaAttribution != "platform" || list[0].LifecycleOperationID != operation || cp.CleanupCommand != nil {
					t.Fatal("damage handoff", err)
				}
				return
			}
			if cp.CleanupCommand == nil || cp.CleanupCommand.OperationID != operation {
				t.Fatal("cleanup command changed")
			}
			for _, commit := range []bool{false, true} {
				grant, err := unconfirmedRelease(t, ctx, s, commit).AuthorizeCheckpointCleanup(ctx, cert, cp.ID, cp.CleanupCommand.SHA256())
				checkRecoveryError(t, "cleanup grant", err, grant)
			}
			grant, err := s.AuthorizeCheckpointCleanup(ctx, cert, cp.ID, cp.CleanupCommand.SHA256())
			if err != nil || grant.Payload.OperationID != operation {
				t.Fatal("confirmed grant", err)
			}
		})
	}
}

func TestCheckpointResumeFailureCommitConfirmation(t *testing.T) {
	s, _, ctx, cert, start, _ := execStoreFixture(t)
	c, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "failure")
	input := CheckpointResumeFailureReport{Version: 1, CheckpointID: c.CheckpointResume.Manifest.CheckpointID, OperationID: c.OperationID, CommandSHA256: c.CheckpointResume.SHA256(), Cause: hostruntime.FailureCause{Version: 1, Stage: "guest_ready", Class: "deadline_exceeded"}}
	var at time.Time
	for _, commit := range []bool{false, true, true} {
		replay, err := unconfirmedRelease(t, ctx, s, commit).RecordCheckpointResumeFailure(ctx, cert, input)
		checkRecoveryError(t, "resume failure", err, replay)
		got, found, err := s.CheckpointResumeFailureCause(ctx, c.OperationID)
		if err != nil || found != commit || (found && (got.RecordedAt.IsZero() || got.Report != input)) || (!at.IsZero() && !at.Equal(got.RecordedAt)) {
			t.Fatal("failure persistence", found, err)
		}
		at = got.RecordedAt
	}
	if replay, err := s.RecordCheckpointResumeFailure(ctx, cert, input); err != nil || !replay {
		t.Fatal("resume failure retry", err)
	}
}

func TestResumeDisposalCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); err != nil {
		t.Fatal(err)
	}
	c, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "disposal")
	cp := disposalRetireAttempt(t, s, db, ctx, cert, c, "retire")
	rid := cp.ResumeRetirementCommand.OperationID
	usageDisk := func() int64 {
		t.Helper()
		u, err := usageFor(ctx, db, "project_id", execProject)
		if err != nil {
			t.Fatal(err)
		}
		return u.DiskMiB
	}
	before := usageDisk()
	admit := func(store *Store) (ResumeDisposalOperation, bool, error) {
		return store.DisposeCheckpointResume(ctx, "admin", execProject, c.MachineID, "dispose", rid)
	}
	var id string
	initial := auditCount(t, ctx, db)
	for _, commit := range []bool{false, true, true} {
		got, replay, err := admit(unconfirmedRelease(t, ctx, s, commit))
		checkRecoveryError(t, "disposal", err, got, replay)
		var current string
		err = db.QueryRowContext(ctx, `SELECT COALESCE((SELECT operation_id FROM checkpoint_resume_disposals WHERE retirement_operation_id=$1),'')`, rid).Scan(&current)
		n := 0
		if commit {
			n = 1
		}
		if err != nil || (current != "") != commit || (id != "" && id != current) || auditCount(t, ctx, db) != initial+n || usageDisk() != before {
			t.Fatal("admission persistence", commit, err)
		}
		id = current
	}
	op, replay, err := admit(s)
	if err != nil || !replay || op.OperationID != id {
		t.Fatal("admission retry", err)
	}
	hash := op.Command.SHA256()
	read := func(store *Store) (ResumeDisposalOperation, error) {
		return store.GetCheckpointResumeDisposal(ctx, "admin", execProject, c.MachineID, id)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		got, err := read(fault)
		checkRecoveryError(t, "read", err, got)
		next, err := fault.NextCheckpointResumeDisposal(ctx, cert)
		checkRecoveryError(t, "delivery", err, next)
		q, g, err := fault.PrepareCheckpointResumeDisposal(ctx, cert, id, hash)
		checkRecoveryError(t, "prepare", err, q, g)
		var prepared bool
		if err = db.QueryRowContext(ctx, `SELECT preparation_request IS NOT NULL FROM checkpoint_resume_disposals WHERE operation_id=$1`, id).Scan(&prepared); err != nil || prepared != commit {
			t.Fatal("preparation persistence", err)
		}
	}
	q, g, err := s.PrepareCheckpointResumeDisposal(ctx, cert, id, hash)
	if err != nil || g.Payload.CommandSHA256 != q.SHA256() {
		t.Fatal("prepare retry", err)
	}
	prep := hostruntime.CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: hash, RequestSHA256: q.SHA256(), SessionID: strings.Repeat("b", 32), InventorySHA256: strings.Repeat("c", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	ex := hostruntime.CheckpointResumeDisposalExecution{Command: q.Command, Preparation: prep}
	for _, commit := range []bool{false, true, true} {
		grant, err := unconfirmedRelease(t, ctx, s, commit).AuthorizeCheckpointResumeDisposal(ctx, cert, ex)
		checkRecoveryError(t, "authorize", err, grant)
		var count int
		n := 0
		if commit {
			n = 1
		}
		if err = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_resume_disposal_executions WHERE disposal_operation_id=$1`, id).Scan(&count); err != nil || count != n || usageDisk() != before {
			t.Fatal("execution persistence", count, err)
		}
	}
	if grant, err := s.AuthorizeCheckpointResumeDisposal(ctx, cert, ex); err != nil || grant.Payload.CommandSHA256 != ex.SHA256() {
		t.Fatal("authorization retry", err)
	}
	result := hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: q.Command, Preparation: prep, QuarantineSHA256: q.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: op.CopyDiskMiB, CompletedAt: prep.PreparedAt.Add(time.Microsecond)}
	checkpointReleaseCommit(t, ctx, s, true, id, func(store *Store) (ResumeDisposalOperation, bool, error) {
		return store.CompleteCheckpointResumeDisposal(ctx, cert, result)
	})
	final, err := read(s)
	if err != nil || !sameCheckpointJSON(final.Result, result) || usageDisk() != before-op.CopyDiskMiB {
		t.Fatal("receipt accounting", err)
	}
}
