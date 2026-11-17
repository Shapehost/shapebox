//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func completeTransitionCleanupTest(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, r TransitionOperation) {
	t.Helper()
	c := r.Command
	var err error
	var held bool
	var needsDisposal bool
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM checkpoint_resume_retirements r WHERE r.checkpoint_id=$1 AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_disposals d WHERE d.resume_operation_id=r.resume_operation_id AND d.result IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM checkpoint_transition_lifecycle d WHERE d.kind='predecessor_disposal' AND d.retired_resume_operation_id=r.resume_operation_id AND d.result IS NOT NULL))`, r.CheckpointID).Scan(&needsDisposal); err != nil {
		t.Fatal(err)
	}
	if needsDisposal {
		var retirementID string
		if err := db.QueryRowContext(ctx, `SELECT operation_id FROM checkpoint_resume_retirements WHERE checkpoint_id=$1`, r.CheckpointID).Scan(&retirementID); err != nil {
			t.Fatal(err)
		}
		d, _, err := s.requestTransitionPredecessorDisposal(ctx, "admin", execProject, c.MachineID, "old-copy", retirementID)
		if err != nil {
			t.Fatal(err)
		}
		dq, _, err := s.prepareTransitionPredecessorDisposal(ctx, cert, d.Command.OperationID, d.Command.SHA256())
		if err != nil {
			t.Fatal(err)
		}
		dp := hostruntime.TransitionPredecessorDisposalPreparation{Version: 1, CommandSHA256: d.Command.SHA256(), RequestSHA256: dq.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: dq.IssuedAt, ExpiresAt: dq.ExpiresAt}
		if _, err = s.authorizeTransitionPredecessorDisposal(ctx, cert, hostruntime.TransitionPredecessorDisposalExecution{Command: d.Command, Preparation: dp}); err != nil {
			t.Fatal(err)
		}
		dr := hostruntime.TransitionPredecessorDisposalResult{Version: 1, Command: d.Command, Preparation: dp, QuarantineSHA256: d.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: d.Command.CopyBudgetMiB(), CompletedAt: time.Now().UTC()}
		if _, _, err = s.completeTransitionPredecessorDisposal(ctx, cert, dr); err != nil {
			t.Fatal(err)
		}

	}
	cleanup, _, err := s.requestTransitionCleanup(ctx, "admin", execProject, c.MachineID, "full-cleanup")
	if err != nil {
		t.Fatal("cleanup admission", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=false WHERE id='admin'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.authorizeTransitionCleanup(ctx, cert, cleanup.Command.OperationID, cleanup.Command.SHA256()); err == nil {
		t.Fatal("revoked cleanup issuer received authority")
	}
	if _, err = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=true WHERE id='admin'`); err != nil {
		t.Fatal(err)
	}
	execution, _, err := s.authorizeTransitionCleanup(ctx, cert, cleanup.Command.OperationID, cleanup.Command.SHA256())
	if err != nil {
		t.Fatal("cleanup authority", err)
	}
	// The receipt is synthetic; bind its timestamp to the actual signed interval
	// instead of assuming identical host and database clock resolution.
	finish := time.Now().UTC()
	if finish.Before(execution.IssuedAt) {
		finish = execution.IssuedAt
	}
	deletion := hostruntime.TransitionCleanupResult{Version: 1, Command: cleanup.Command, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: cleanup.Command.StartOperationID, CommandSHA256: cleanup.Command.StartCommandSHA256, DeleteOperationID: cleanup.Command.OperationID, ProfileSHA256: cleanup.Command.ProfileSHA256, DeletedAt: finish, RuntimeStopped: true, DisksRemoved: true}, ArtifactsRemoved: true, CompletedAt: finish}
	if !execution.AcceptsResult(deletion) {
		t.Fatalf("cleanup fixture: execution=%v result=%v issued=%s finish=%s expires=%s", execution.Valid(), deletion.ValidFor(cleanup.Command), execution.IssuedAt.Format(time.RFC3339Nano), finish.Format(time.RFC3339Nano), execution.ExpiresAt.Format(time.RFC3339Nano))
	}
	missing := deletion
	missing.Deleted.DisksRemoved = false
	if _, _, err = s.completeTransitionCleanup(ctx, cert, missing); err == nil {
		t.Fatal("missing physical removal accepted")
	}
	if _, replay, err := s.completeTransitionCleanup(ctx, cert, deletion); err != nil || replay {
		t.Fatal("full cleanup", err)
	}
	if _, replay, err := s.completeTransitionCleanup(ctx, cert, deletion); err != nil || !replay {
		t.Fatal("full cleanup replay", err)
	}
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NOT NULL AND compute_released_at IS NOT NULL AND disk_released_at IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM machine_checkpoint_reservations h JOIN machine_checkpoints c ON c.id=h.checkpoint_id WHERE c.machine_id=$1 AND h.released_at IS NULL)`, c.MachineID).Scan(&held); err != nil || !held {
		t.Fatal("physical cleanup did not release all debt", err)
	}

}
