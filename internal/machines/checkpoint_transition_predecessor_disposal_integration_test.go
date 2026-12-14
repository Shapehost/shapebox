//go:build integration

package machines

import (
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func TestTransitionPredecessorDisposalPreservesTargetAllocation(t *testing.T) {
	testTransitionPredecessorDisposal(t, false, false)
}
func TestTransitionPredecessorDisposalBindsOldIssuedIntent(t *testing.T) {
	testTransitionPredecessorDisposal(t, true, false)
}
func TestTransitionPredecessorDisposalCommitFailure(t *testing.T) {
	testTransitionPredecessorDisposal(t, false, true)
}
func testTransitionPredecessorDisposal(t *testing.T, previous, inject bool) {
	s, db, ctx, cert, admitted := terminalTransitionFixture(t, previous)
	var retirementID string
	if err := db.QueryRowContext(ctx, `SELECT operation_id FROM checkpoint_resume_retirements WHERE checkpoint_id=$1`, admitted.CheckpointID).Scan(&retirementID); err != nil {
		t.Fatal(err)
	}
	op := lifecycleAdmission(t, ctx, s, inject, func(store *Store) (TransitionPredecessorDisposalOperation, bool, error) {
		return store.requestTransitionPredecessorDisposal(ctx, "admin", execProject, admitted.Command.MachineID, "predecessor", retirementID)
	})
	if (op.Command.PreviousDisposal != nil) != previous {
		t.Fatal("old issued disposal bridge selection")
	}
	if op.Command.Transition.Identity.NodeGenerationSHA256 == op.Command.Retirement.Command.Resume.Identity.NodeGenerationSHA256 {
		t.Fatal("fixture not cross-generation")
	}
	q, g, err := lifecyclePreparation(t, ctx, s, inject, op.Command.OperationID, func(store *Store) (hostruntime.TransitionPredecessorDisposalPreparationRequest, executiongrant.Grant, error) {
		return store.prepareTransitionPredecessorDisposal(ctx, cert, op.Command.OperationID, op.Command.SHA256())
	})
	if err != nil {
		t.Fatal("prepare", err)
	}
	if g.Payload.Scope != executiongrant.CheckpointTransitionPredecessorDisposalPrepareScope || g.Payload.NodeGenerationSHA256 != admitted.Command.NodeGeneration {
		t.Fatal("historical generation used as current authority")
	}
	p := hostruntime.TransitionPredecessorDisposalPreparation{Version: 1, CommandSHA256: op.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	e := hostruntime.TransitionPredecessorDisposalExecution{Command: op.Command, Preparation: p}
	result := hostruntime.TransitionPredecessorDisposalResult{Version: 1, Command: op.Command, Preparation: p, QuarantineSHA256: op.Command.Retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: op.Command.CopyBudgetMiB(), CompletedAt: time.Now().UTC()}
	if _, _, err = s.completeTransitionPredecessorDisposal(ctx, cert, result); err == nil {
		t.Fatal("unissued physical receipt accepted")
	}
	grant, err := lifecycleGrant(t, ctx, s, inject, op.Command.OperationID, func(store *Store) (executiongrant.Grant, error) {
		return store.authorizeTransitionPredecessorDisposal(ctx, cert, e)
	})
	if err != nil {
		t.Fatal("authorize", err)
	}
	if grant.Payload.Scope != executiongrant.CheckpointTransitionPredecessorDisposalScope || grant.Payload.NodeGenerationSHA256 != admitted.Command.NodeGeneration {
		t.Fatal("wrong disposal authority")
	}
	result.CompletedAt = time.Now().UTC()
	bad := result
	bad.ObjectsRemoved = false
	if _, _, err = s.completeTransitionPredecessorDisposal(ctx, cert, bad); err == nil {
		t.Fatal("no unlink proof accepted")
	}
	confirmed := checkpointReleaseCommit(t, ctx, s, inject, result.Command.OperationID, func(store *Store) (TransitionPredecessorDisposalOperation, bool, error) {
		return store.CompleteCheckpointTransitionPredecessorDisposal(ctx, cert, result)
	})
	if !sameCheckpointJSON(confirmed.Result, result) {
		t.Fatal("confirmed disposal receipt changed")
	}
	if _, replay, err := s.completeTransitionPredecessorDisposal(ctx, cert, result); err != nil || !replay {
		t.Fatal("receipt replay", err)
	}
	var held bool
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NULL AND disk_released_at IS NULL AND released_at IS NULL) AND EXISTS(SELECT 1 FROM machine_checkpoint_reservations WHERE checkpoint_id=$2 AND released_at IS NULL AND disk_mib=2*$3) AND EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$4 AND copy_disk_mib=$3) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$5)`, admitted.Command.MachineID, admitted.CheckpointID, op.Command.CopyBudgetMiB(), op.Command.Retirement.Command.Resume.Identity.OperationID, admitted.Command.OperationID).Scan(&held); err != nil || !held {
		t.Fatal("target/source allocation changed", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	cp, err := scanCheckpoint(tx.QueryRowContext(ctx, `SELECT `+checkpointColumns+` FROM machine_checkpoints WHERE id=$1`, admitted.CheckpointID))
	if err != nil {
		t.Fatal(err)
	}
	refs, err := checkpointDisposalReferences(ctx, tx, cp)
	if err != nil || len(refs) != 1 || refs[0] != result.StoreDisposal() {
		t.Fatal("typed predecessor reference reader", err)
	}
	if _, _, err = resumeDisposalAllocation(ctx, tx, cp, op.Command.Retirement); err == nil {
		t.Fatal("legacy allocator can release same predecessor again")
	}

}

func TestTransitionPreparationRefusesLivePredecessorDisposal(t *testing.T) {
	s, _, ctx, _, old, policy, evidence, artifact := transitionPreparationFixture(t, true, false)
	if err := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", policy); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "live-predecessor", policy.PolicyID, artifact, evidence); err == nil {
		t.Fatal("live predecessor disposal interval admitted transition")
	}
}
