package checkpoint

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestTransitionAmbiguousRetirementRequiresDistinctPhysicalDisposal(t *testing.T) {
	s, _, m, o, refs := transitionLifecycleFixture(t)
	ctx := context.Background()
	proof := TransitionAmbiguousRetirement{Version: 1, ClaimSHA256: o.ClaimSHA256(), ExecutionSHA256: strings.Repeat("1", 64), PreparedSHA256: strings.Repeat("2", 64), AbsenceSHA256: strings.Repeat("3", 64), ReceiptSHA256: strings.Repeat("4", 64), QuarantineSHA256: strings.Repeat("5", 64), RetainedDiskMiB: 128, RetiredAt: o.PriorOwnership.RetiredAttempts[0].RetiredAt.Add(2 * time.Second)}
	wrong := proof
	wrong.PreparedSHA256 = ""
	if _, err := s.RecordTransitionAmbiguousRetirement(ctx, m.CheckpointID, m.SHA256(), o.Resume, wrong); err == nil {
		t.Fatal("missing prepared binding accepted")
	}
	next, err := s.RecordTransitionAmbiguousRetirement(ctx, m.CheckpointID, m.SHA256(), o.Resume, proof)
	if err != nil || !next.ValidFor(m) || next.Phase != "transition_ambiguous_quarantined" || next.Runtime != nil || next.ResumeExit != nil || next.UnlaunchedRetirement != nil || next.ClaimSHA256() != o.ClaimSHA256() {
		t.Fatal("ambiguous lifecycle", err)
	}
	replay, err := s.RecordTransitionAmbiguousRetirement(ctx, m.CheckpointID, m.SHA256(), o.Resume, proof)
	if err != nil || replay.SHA256() != next.SHA256() {
		t.Fatal("replay", err)
	}
	wrong = proof
	wrong.AbsenceSHA256 = strings.Repeat("6", 64)
	if _, err = s.RecordTransitionAmbiguousRetirement(ctx, m.CheckpointID, m.SHA256(), o.Resume, wrong); err == nil {
		t.Fatal("changed absence replay accepted")
	}
	if _, err = s.RecordTransitionUnlaunchedRetirement(ctx, m.CheckpointID, m.SHA256(), o.Resume, transitionUnlaunched(m, o)); err == nil {
		t.Fatal("ambiguous relabeled never-launched")
	}
	if _, err = s.RecordTransitionRunning(ctx, m.CheckpointID, m.SHA256(), o.Resume, transitionRuntime(m, o)); err == nil {
		t.Fatal("ambiguous relaunched")
	}
	if _, err = s.RetireTransition(ctx, m.CheckpointID, m.SHA256(), o.Resume, refs, nil); err == nil {
		t.Fatal("missing disposal credited")
	}
	disposal := ResumeRetirementDisposalReference{Version: 1, OperationID: strings.Repeat("0", 32), RetirementSHA256: proof.SHA256(), ReceiptSHA256: strings.Repeat("7", 64), DisposedAt: proof.RetiredAt.Add(time.Second)}
	retired, err := s.RetireTransition(ctx, m.CheckpointID, m.SHA256(), o.Resume, refs, &disposal)
	if err != nil || !retired.ValidFor(m) || retired.Phase != "transition_retired" || retired.AmbiguousRetirement == nil || retired.ResumeExit != nil {
		t.Fatal("physical retirement", err)
	}
	if _, err = s.Verify(ctx, m.CheckpointID, m.SHA256()); err != nil {
		t.Fatal("source changed", err)
	}
}
