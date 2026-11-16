//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

func disposalRetireAttempt(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, current Command, key string) CheckpointOperation {
	t.Helper()
	cp, e := scanCheckpoint(db.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE resume_operation_id=$1`, current.OperationID))
	if e != nil {
		t.Fatal(e)
	}
	identity := current.CheckpointResume.ResumeIdentity()
	expected := checkpoint.Ownership{Version: 1, CheckpointID: cp.ID, ManifestSHA256: cp.SuspendReceipt.Manifest.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &cp.SuspendReceipt.SourceExit, Resume: &identity}
	if prior := current.CheckpointResume.RetryOwnership; prior != nil {
		expected = *prior
		expected.Revision++
		expected.Phase = "resume_claimed"
		expected.Resume = &identity
	}
	pin := strings.Repeat("e", 64)
	cp, _, e = s.RetireCheckpointResume(ctx, "admin", execProject, current.MachineID, key, expected, pin, pin)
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
	result := hostruntime.CheckpointResumeRetirementResult{Version: 1, Command: q.Command, FenceSHA256: q.Command.FenceSHA256(), Preparation: prep, QuarantineSHA256: pin, RetainedDiskMiB: 128, CompletedAt: prep.PreparedAt.Add(time.Microsecond)}
	cp, _, e = s.CompleteCheckpointResumeRetirement(ctx, cert, result)
	if e != nil {
		t.Fatal(e)
	}
	return cp
}
func TestResumeDisposalProvenanceAndExactlyOnceAccounting(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	if _, e := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'admin','owner')`, execProject); e != nil {
		t.Fatal(e)
	}
	current, _ := warmCleanupResumeAttempt(t, s, ctx, cert, start, "first-attempt")
	budget := current.Template.MemoryMiB + current.Template.DiskMiB + 64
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
	for iteration, kind := range []string{"checkpoint_initial", "attempt_additional"} {
		key := kind
		cp := disposalRetireAttempt(t, s, db, ctx, cert, current, "retire-"+key)
		if _, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "incomplete-"+key); !errors.Is(e, ErrConflict) {
			t.Fatal("cleanup accepted missing terminal disposal", e)
		}
		retirementID := cp.ResumeRetirementCommand.OperationID
		if _, _, e := s.DisposeCheckpointResume(ctx, "operator", execProject, current.MachineID, key, retirementID); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("ordinary user admitted disposal", e)
		}
		if iteration == 0 {
			if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET disk_mib=$2 WHERE checkpoint_id=$1`, cp.ID, 2*budget); e != nil {
				t.Fatal(e)
			}
			if _, _, e := s.DisposeCheckpointResume(ctx, "admin", execProject, current.MachineID, "unproven", retirementID); !errors.Is(e, ErrConflict) {
				t.Fatal("ambiguous initial allocation accepted", e)
			}
			if _, e := db.ExecContext(ctx, `UPDATE machine_checkpoint_reservations SET disk_mib=$2 WHERE checkpoint_id=$1`, cp.ID, 3*budget); e != nil {
				t.Fatal(e)
			}
		}
		before := usageDisk()
		disposal, replay, e := s.DisposeCheckpointResume(ctx, "admin", execProject, current.MachineID, key, retirementID)
		if e != nil || replay || disposal.ReservationKind != kind || disposal.CopyDiskMiB != budget {
			t.Fatal("admission", disposal.ReservationKind, e)
		}
		if _, replay, e = s.DisposeCheckpointResume(ctx, "admin", execProject, current.MachineID, key, retirementID); e != nil || !replay {
			t.Fatal("admission replay", e)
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
		execution := hostruntime.CheckpointResumeDisposalExecution{Command: q.Command, Preparation: prep}
		if _, e = s.AuthorizeCheckpointResumeDisposal(ctx, cert, execution); e != nil {
			t.Fatal(e)
		}
		if usageDisk() != before {
			t.Fatal("nonterminal disposal released hold")
		}
		result := hostruntime.CheckpointResumeDisposalResult{Version: 1, Command: q.Command, Preparation: prep, QuarantineSHA256: q.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: budget, CompletedAt: prep.PreparedAt.Add(time.Microsecond)}
		bad := result
		bad.Preparation.InventorySHA256 = strings.Repeat("f", 64)
		if _, _, e = s.CompleteCheckpointResumeDisposal(ctx, cert, bad); !errors.Is(e, ErrConflict) {
			t.Fatal("unauthorized inventory accepted", e)
		}
		bad = result
		bad.ObjectsRemoved = false
		if _, _, e = s.CompleteCheckpointResumeDisposal(ctx, cert, bad); !errors.Is(e, ErrInvalid) {
			t.Fatal("partial deletion accepted", e)
		}
		if usageDisk() != before {
			t.Fatal("invalid result released hold")
		}
		if _, _, e = s.CompleteCheckpointResumeDisposal(ctx, cert, result); e != nil {
			t.Fatal(e)
		}
		if _, replay, e = s.CompleteCheckpointResumeDisposal(ctx, cert, result); e != nil || !replay {
			t.Fatal("completion replay", e)
		}
		if usageDisk() != before-budget {
			t.Fatal("copy reservation release not exactly once")
		}
		var held int64
		if e = db.QueryRowContext(ctx, `SELECT disk_mib FROM machine_checkpoint_reservations WHERE checkpoint_id=$1 AND released_at IS NULL`, cp.ID).Scan(&held); e != nil || held != 2*budget {
			t.Fatal("source/checkpoint budgets changed", held, e)
		}
		next, e = s.NextCheckpointResumeDisposal(ctx, cert)
		if e != nil || next != nil {
			t.Fatal("completed disposal still queued", e)
		}
		if _, e = s.GetCheckpointResumeDisposal(ctx, "admin", execProject, current.MachineID, disposal.OperationID); e != nil {
			t.Fatal(e)
		}
		if iteration == 0 {
			retry, _, e := s.Resume(ctx, "operator", execProject, current.MachineID, "second-attempt")
			if e != nil {
				t.Fatal(e)
			}
			current = *retry.ResumeCommand
		}
	}
	beforeCleanup := usageDisk()
	cleanup, _, e := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "all-disposals-cleanup")
	if e != nil || cleanup.CleanupCommand == nil {
		t.Fatal("fully disposed cleanup admission", e)
	}
	cc := *cleanup.CleanupCommand
	if cc.Version != 2 || len(cc.ResumeDisposals) != 2 || cc.StartOperationID != start.OperationID || cc.StartCommandSHA256 != start.SHA256() || cc.StartOperationID == current.OperationID {
		t.Fatal("cleanup lost disposal chain or used never-launched runtime")
	}
	if usageDisk() != beforeCleanup {
		t.Fatal("cleanup admission released storage")
	}
	if _, e = s.AuthorizeCheckpointCleanup(ctx, cert, cleanup.ID, cc.SHA256()); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	terminal := hostruntime.CheckpointCleanupResult{Version: 1, Command: cc, ArtifactsRemoved: true, CompletedAt: now, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: cc.StartOperationID, CommandSHA256: cc.StartCommandSHA256, DeleteOperationID: cc.OperationID, ProfileSHA256: cc.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}}
	badCleanup := terminal
	badCleanup.Command.ResumeDisposals = append([]checkpoint.ResumeRetirementDisposalReference(nil), cc.ResumeDisposals...)
	badCleanup.Command.ResumeDisposals = badCleanup.Command.ResumeDisposals[:1]
	if _, _, e = s.CompleteCheckpointCleanup(ctx, cert, badCleanup); !errors.Is(e, ErrConflict) {
		t.Fatal("partial cleanup chain accepted", e)
	}
	if usageDisk() != beforeCleanup {
		t.Fatal("invalid cleanup released storage")
	}
	if _, _, e = s.CompleteCheckpointCleanup(ctx, cert, terminal); e != nil {
		t.Fatal(e)
	}
	if _, replay, e := s.CompleteCheckpointCleanup(ctx, cert, terminal); e != nil || !replay {
		t.Fatal("terminal cleanup replay", e)
	}
	if usageDisk() != 0 {
		t.Fatal("terminal cleanup left storage charged")
	}
	if _, e := db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=false WHERE id='admin'`); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.DisposeCheckpointResume(ctx, "admin", execProject, current.MachineID, "checkpoint_initial", strings.Repeat("e", 32)); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("demoted admin replay", e)
	}
}
