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

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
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

// checkpointDeletedMachine asserts the end state of a completed checkpoint
// delete that ends the machine: deleted on both sides, still on the operation
// it was on at admission, its one reservation released, and the cleanup
// operation succeeded (CKP-112).
func checkpointDeletedMachine(t *testing.T, ctx context.Context, db *sql.DB, machine, current, cleanup string) {
	t.Helper()
	var desired, observed, op string
	if e := db.QueryRowContext(ctx, `SELECT desired_state,observed_state,current_operation_id FROM machines WHERE id=$1`, machine).Scan(&desired, &observed, &op); e != nil || desired != "deleted" || observed != "deleted" || op != current {
		t.Fatalf("checkpoint-deleted machine desired=%s observed=%s current=%s want current=%s (%v)", desired, observed, op, current, e)
	}
	var rows, released int
	if e := db.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE released_at IS NOT NULL AND compute_released_at IS NOT NULL) FROM machine_reservations WHERE machine_id=$1`, machine).Scan(&rows, &released); e != nil || rows != 1 || released != 1 {
		t.Fatalf("checkpoint-deleted reservation rows=%d released=%d (%v)", rows, released, e)
	}
	var status string
	if e := db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1`, cleanup).Scan(&status); e != nil || status != "succeeded" {
		t.Fatalf("checkpoint cleanup operation %s (%v)", status, e)
	}
}

func TestResumeDisposalProvenanceAndExactlyOnceAccounting(t *testing.T) {
	testResumeDisposal(t, false)
}

func TestResumeDisposalCommitFailure(t *testing.T) {
	testResumeDisposal(t, true)
}

func testResumeDisposal(t *testing.T, inject bool) {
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
		confirmed := checkpointReleaseCommit(t, ctx, s, inject, result.Command.OperationID, func(store *Store) (ResumeDisposalOperation, bool, error) {
			return store.CompleteCheckpointResumeDisposal(ctx, cert, result)
		})
		if !sameCheckpointJSON(confirmed.Result, result) {
			t.Fatal("confirmed disposal receipt changed")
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
			// The node takes the resume grant before it claims the attempt; that
			// records the attempt's command receipt, which Desired serves.
			if _, e = s.AuthorizeResume(ctx, cert, retry.ID, current.SHA256()); e != nil {
				t.Fatal("second attempt grant", e)
			}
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
	// CKP-112: the machine is still on the consumed failed attempt, not on the
	// command's source start. A completion bound to anything else, or finding
	// no unreleased reservation, refuses whole.
	unbound := func(name, breakSQL string, breakArgs []any, restoreSQL string, restoreArgs []any) {
		t.Helper()
		if _, e := db.ExecContext(ctx, breakSQL, breakArgs...); e != nil {
			t.Fatal(name, e)
		}
		if _, _, e := s.CompleteCheckpointCleanup(ctx, cert, terminal); !errors.Is(e, ErrCheckpointCleanupBinding) {
			t.Fatal(name, "unbound completion", e)
		}
		if _, e := db.ExecContext(ctx, restoreSQL, restoreArgs...); e != nil {
			t.Fatal(name, e)
		}
		var state string
		var receipt, held bool
		if e := db.QueryRowContext(ctx, `SELECT state,cleanup_receipt IS NOT NULL FROM machine_checkpoints WHERE id=$1`, cleanup.ID).Scan(&state, &receipt); e != nil || state != "cleaning" || receipt {
			t.Fatal(name, "partial anchor", state, receipt, e)
		}
		if e := db.QueryRowContext(ctx, `SELECT observed_state<>'deleted' AND (SELECT released_at IS NULL FROM machine_reservations WHERE machine_id=$1) FROM machines WHERE id=$1`, current.MachineID).Scan(&held); e != nil || !held {
			t.Fatal(name, "partial machine release", e)
		}
		if usageDisk() != beforeCleanup {
			t.Fatal(name, "unbound cleanup released storage")
		}
	}
	machine := []any{current.MachineID}
	moveCurrent := `UPDATE machines SET current_operation_id=$2,assignment_id=$3 WHERE id=$1`
	unbound("source start current", moveCurrent, []any{current.MachineID, start.OperationID, start.AssignmentID}, moveCurrent, []any{current.MachineID, current.OperationID, current.AssignmentID})
	unbound("desired not deleted", `UPDATE machines SET desired_state='suspended' WHERE id=$1`, machine, `UPDATE machines SET desired_state='deleted' WHERE id=$1`, machine)
	unbound("reservation released", `UPDATE machine_reservations SET released_at=clock_timestamp() WHERE machine_id=$1`, machine, `UPDATE machine_reservations SET released_at=NULL WHERE machine_id=$1`, machine)
	if _, _, e = s.CompleteCheckpointCleanup(ctx, cert, terminal); e != nil {
		t.Fatal(e)
	}
	checkpointDeletedMachine(t, ctx, db, current.MachineID, current.OperationID, cc.OperationID)
	for _, op := range []Command{current, start} {
		if desired, e := s.Desired(ctx, cert, op.OperationID, op.SHA256()); e != nil || desired.DesiredState != "superseded" || desired.DeleteOperationID != "" {
			t.Fatal("retryable cleanup desired state", op.OperationID, desired.DesiredState, e)
		}
	}
	if _, replay, e := s.CompleteCheckpointCleanup(ctx, cert, terminal); e != nil || !replay {
		t.Fatal("terminal cleanup replay", e)
	}
	checkpointDeletedMachine(t, ctx, db, current.MachineID, current.OperationID, cc.OperationID)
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
