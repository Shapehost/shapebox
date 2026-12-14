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

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func completeTransitionCleanupTest(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, r TransitionOperation) {
	t.Helper()
	runTransitionCleanup(t, s, db, ctx, cert, r, false)
}

func runTransitionCleanup(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, r TransitionOperation, inject bool) {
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
	if inject {
		transitionAdmissionConfirmation(t, ctx, db, s, func(store *Store) (TransitionCleanupOperation, bool, error) {
			return store.requestTransitionCleanup(ctx, "admin", execProject, c.MachineID, "full-cleanup")
		})
	}
	cleanup, _, err := s.requestTransitionCleanup(ctx, "admin", execProject, c.MachineID, "full-cleanup")
	if err != nil {
		t.Fatal("cleanup admission", err)
	}
	// CKP-113: until the cleanup completes the current operation reads
	// deleted (no ordinary deletion operation), as before.
	current := transitionCleanupCurrentCommand(t, ctx, db, c)
	// A never-delivered current command (a never-launched transition) has no
	// command receipt: Desired refuses it before and after, as on the base,
	// and the node never polls it.
	var delivered bool
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_command_receipts WHERE operation_id=$1)`, current.OperationID).Scan(&delivered); err != nil {
		t.Fatal(err)
	}
	desiredBefore, err := s.Desired(ctx, cert, current.OperationID, current.SHA256())
	if delivered && (err != nil || desiredBefore.DesiredState != "deleted" || desiredBefore.DeleteOperationID != "") {
		t.Fatal("desired before transition cleanup", desiredBefore, err)
	}
	if !delivered && !errors.Is(err, ErrConflict) {
		t.Fatal("undelivered desired before transition cleanup", desiredBefore, err)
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
	if inject {
		transitionDeliveryConfirmation(t, ctx, s, func(store *Store) (hostruntime.TransitionCleanupExecution, executiongrant.Grant, error) {
			return store.authorizeTransitionCleanup(ctx, cert, cleanup.Command.OperationID, cleanup.Command.SHA256())
		})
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
	confirmed := checkpointReleaseCommit(t, ctx, s, inject, deletion.Command.OperationID, func(store *Store) (TransitionCleanupOperation, bool, error) {
		return store.CompleteCheckpointTransitionCleanup(ctx, cert, deletion)
	})
	if !sameCheckpointJSON(confirmed.Result, deletion) {
		t.Fatal("full cleanup receipt changed")
	}
	if _, replay, err := s.completeTransitionCleanup(ctx, cert, deletion); err != nil || !replay {
		t.Fatal("full cleanup replay", err)
	}
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND released_at IS NOT NULL AND compute_released_at IS NOT NULL AND disk_released_at IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM machine_checkpoint_reservations h JOIN machine_checkpoints c ON c.id=h.checkpoint_id WHERE c.machine_id=$1 AND h.released_at IS NULL)`, c.MachineID).Scan(&held); err != nil || !held {
		t.Fatal("physical cleanup did not release all debt", err)
	}
	// CKP-113: the completed cleanup bound to the current operation reads
	// superseded, like a completed typed checkpoint deletion, so the node
	// stops reporting "missing desired deletion operation" every tick.
	if after := transitionCleanupCurrentCommand(t, ctx, db, c); after.OperationID != current.OperationID || after.SHA256() != current.SHA256() {
		t.Fatal("transition cleanup moved the current operation", after.OperationID, current.OperationID)
	}
	desiredAfter, err := s.Desired(ctx, cert, current.OperationID, current.SHA256())
	if delivered && (err != nil || desiredAfter.DesiredState != "superseded" || desiredAfter.DeleteOperationID != "" || desiredAfter.CurrentOperationID != current.OperationID) {
		t.Fatal("desired after transition cleanup", desiredAfter, err)
	}
	if !delivered && !errors.Is(err, ErrConflict) {
		t.Fatal("undelivered desired after transition cleanup", desiredAfter, err)
	}
	transitionCleanupDesiredBinding(t, s, db, ctx, cert, current, cleanup.Command.OperationID)
}

func transitionCleanupCurrentCommand(t *testing.T, ctx context.Context, db *sql.DB, c Command) Command {
	t.Helper()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var current string
	if err = tx.QueryRowContext(ctx, `SELECT current_operation_id FROM machines WHERE id=$1`, c.MachineID).Scan(&current); err != nil {
		t.Fatal(err)
	}
	command, err := loadCommand(ctx, tx, c.NodeID, current)
	if err != nil {
		t.Fatal(err)
	}
	return command
}

// transitionCleanupDesiredBinding checks that only a completed cleanup bound
// to the current command maps deleted to superseded. Each case runs in its own
// rolled-back transaction.
func transitionCleanupDesiredBinding(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, current Command, cleanup string) {
	t.Helper()
	otherHash := current
	otherHash.Generation++
	// rv929: another transition resume command under the same operation and
	// machine command preimage. It must not bind through the cleanup's edge.
	otherTransition := otherHash
	if current.CheckpointTransition != nil {
		transition := *current.CheckpointTransition
		transition.PreparationID = strings.Repeat("6", 32)
		otherTransition = current
		otherTransition.CheckpointTransition = &transition
	}
	for _, tc := range []struct {
		name     string
		change   string
		command  Command
		node     string
		want     bool
		conflict bool
	}{
		{name: "bound", command: current, node: current.NodeID, want: true},
		// Anything short of a completed, settled cleanup keeps deleted.
		{name: "operation not succeeded", change: `UPDATE operations SET status='running' WHERE id=$1`, command: current, node: current.NodeID},
		{name: "no result", change: `UPDATE checkpoint_transition_lifecycle SET result=NULL,completed_at=NULL WHERE operation_id=$1`, command: current, node: current.NodeID},
		{name: "machine not observed deleted", change: `UPDATE machines SET observed_state='stopped' WHERE id=(SELECT machine_id FROM checkpoint_resume_attempts a JOIN checkpoint_transition_lifecycle l ON l.resume_operation_id=a.operation_id WHERE l.operation_id=$1)`, command: current, node: current.NodeID},
		{name: "machine reservation held", change: `UPDATE machine_reservations SET released_at=NULL WHERE machine_id=(SELECT machine_id FROM checkpoint_resume_attempts a JOIN checkpoint_transition_lifecycle l ON l.resume_operation_id=a.operation_id WHERE l.operation_id=$1)`, command: current, node: current.NodeID},
		{name: "checkpoint reservation held", change: `UPDATE machine_checkpoint_reservations SET released_at=NULL,release_receipt=NULL WHERE checkpoint_id IN (SELECT k.id FROM machine_checkpoints k JOIN checkpoint_resume_attempts a ON a.machine_id=k.machine_id JOIN checkpoint_transition_lifecycle l ON l.resume_operation_id=a.operation_id WHERE l.operation_id=$1)`, command: current, node: current.NodeID},
		{name: "other node", command: current, node: "other-node"},
		// A completed cleanup that does not bind this exact command is a conflict.
		{name: "other command hash", command: otherHash, node: current.NodeID, conflict: true},
		{name: "other transition command", command: otherTransition, node: current.NodeID, conflict: true},
		{name: "foreign cleanup machine", change: `UPDATE checkpoint_transition_lifecycle SET command=jsonb_set(command,'{machine_id}',to_jsonb(repeat('7',32))) WHERE operation_id=$1`, command: current, node: current.NodeID, conflict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if tc.change != "" {
				if _, err = tx.ExecContext(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
					t.Fatal(err)
				}
				changed, err := tx.ExecContext(ctx, tc.change, cleanup)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := changed.RowsAffected(); err != nil || n == 0 {
					t.Fatal("binding case changed nothing", n, err)
				}
			}
			got, err := transitionCleanupSupersedes(ctx, tx, tc.command, tc.node)
			if tc.conflict {
				if !errors.Is(err, ErrConflict) || got {
					t.Fatal("unbound cleanup", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatal(got, err)
			}
		})
	}
}
