package serviceinstall

import (
	"context"
	"fmt"
	"maps"
	"os"
)

// Bind the current directory to the operator's reviewed plan and the
// authenticated history captured before any service was stopped.
func (in upgradeCompletionInput) matchesSettledPlan(proof upgradeHistoricalProof, dir string) bool {
	if !validHash(in.reviewed) || dir != fmt.Sprintf("%04d-%s", len(in.settled.Attempts)+1, in.reviewed) {
		return false
	}
	used, err := consumedUpgradeAuthorizations(in.settled, proof.HeadReceiptSHA256)
	return err == nil && maps.Equal(used, proof.Consumed)
}

// protected rechecks service ownership, the stopped agent lock, marker
// absence, pinned releases and the exact installed file set. The writer
// holds DATA throughout. Only its append can advance the expected journal.
func (in upgradeCompletionInput) stackTail(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, expected *upgradeJournalSnapshot, restored bool, protected func(context.Context) error) (upgradeInterruptedTail, error) {
	var zero upgradeInterruptedTail
	if upgradeReviewExpired(ctx) || expected == nil || len(expected.attempts) == 0 || protected == nil || !in.stage.intact() || protected(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	dir := expected.attempts[len(expected.attempts)-1]
	if !in.matchesSettledPlan(proof, dir) {
		return zero, ErrRecoveryRequired
	}
	records := expected.records[dir]
	n := len(records) - 1
	if restored {
		n--
		if n != 6 && n != 8 {
			return zero, ErrRecoveryRequired
		}
	} else if n != 8 && n != 9 {
		return zero, ErrRecoveryRequired
	}
	name, _, err := checkStartPrefix(in.stage.data, expected, proof, plan, n, restored)
	if err != nil || name != dir || !in.stage.intact() || protected(ctx) != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return upgradeInterruptedTail{NodeID: proof.NodeID, Reviewed: in.reviewed, Directory: dir, Proof: proof, Records: maps.Clone(records), Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}, nil
}

func (in upgradeCompletionInput) writerStack(root *os.File, proof upgradeHistoricalProof, plan upgradeJournalPlan, original upgradeHelperProcess, restored bool, current func() *upgradeJournalSnapshot, protected func(context.Context) error) stoppedStackReview {
	// Separate writerStack instances belong to separate helper starts.
	// Within one start, retain the first full sample across journal advances.
	var identity stoppedResourceIdentity
	var initial stoppedUpgradeUnits
	var prefix map[string]string
	stack := stoppedStackReview{probe: stoppedHelperStack, continuity: func(ctx context.Context, first stoppedUpgradeUnits, dev, ino uint64) error {
		expected := current()
		tail, err := in.stackTail(ctx, proof, plan, expected, restored, protected)
		if err != nil {
			return ErrRecoveryRequired
		}
		pending := identity
		var check func(context.Context, stoppedUpgradeUnits, uint64, uint64) error
		if restored {
			check = restoredResourceContinuity(root, in.settled, tail, original, &pending)
		} else {
			check = targetResourceContinuity(root, in.settled, tail, original, in.target, &pending)
		}
		if check(ctx, first, dev, ino) != nil || current() != expected {
			return ErrRecoveryRequired
		}
		if _, err := in.stackTail(ctx, proof, plan, expected, restored, protected); err != nil || current() != expected || !stoppedUpgradeRoot(root) || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		if !restored && prefix == nil && len(tail.Records) == 9 {
			initial, prefix = first, maps.Clone(tail.Records)
		}
		identity = pending
		return nil
	}}
	// The next journal phase can include a reopen marker. Carry only the
	// resource identity across that boundary. The start writer verifies
	// the new journal and marker independently.
	stack.hierarchy = func(ctx context.Context, stopped stoppedUpgradeUnits, running *runningUpgradeUnits) error {
		if upgradeReviewExpired(ctx) || !stoppedUpgradeRoot(root) ||
			withUpgradeSample(ctx, func() error { return identity.checkTransition(root, proof, stopped, running) }) != nil ||
			!stoppedUpgradeRoot(root) || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if !restored {
		stack.incompatibleLimits = probeCandidateLimits
		// This callback only rechecks continuity. It cannot classify a probe
		// failure or give the writer permission to stop a helper.
		stack.failedResources = func(ctx context.Context, expected *upgradeJournalSnapshot, first stoppedUpgradeUnits, dev, ino uint64) error {
			if prefix == nil || expected == nil || len(expected.attempts) == 0 || !first.sameStoppedStart(initial, proof.Host.MemoryTotalBytes) {
				return ErrRecoveryRequired
			}
			records := expected.records[expected.attempts[len(expected.attempts)-1]]
			_, rollback := records["rollback_intent.json"]
			tail, err := in.stackTail(ctx, proof, plan, expected, rollback, protected)
			if err != nil {
				return ErrRecoveryRequired
			}
			forward := maps.Clone(tail.Records)
			delete(forward, "rollback_intent.json")
			if !maps.Equal(prefix, forward) {
				return ErrRecoveryRequired
			}
			retained := identity
			if checkTargetResources(root, in.settled, tail, original, in.target, &retained, true)(ctx, first, dev, ino) != nil || retained != identity {
				return ErrRecoveryRequired
			}
			if _, err := in.stackTail(ctx, proof, plan, expected, rollback, protected); err != nil || !stoppedUpgradeRoot(root) || upgradeReviewExpired(ctx) {
				return ErrRecoveryRequired
			}
			return nil
		}
	}
	return stack
}
