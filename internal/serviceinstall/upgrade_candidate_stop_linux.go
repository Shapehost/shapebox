package serviceinstall

import "context"

// Only the active writer may stop a failed candidate. The caller pins its
// live cgroup and membership on every before read and retains ownership
// across the rollback intent append.
func stopUpgradeCandidate(ctx context.Context, installed Plan, candidate stoppedUpgradeUnits, previous stoppedGroupSample, memory, inode uint64, h helperStop, intent func(context.Context, func(context.Context) error) (func(context.Context) error, error)) (stoppedGroupSample, error) {
	var zero stoppedGroupSample
	if upgradeReviewExpired(ctx) || intent == nil || h.before == nil || h.check == nil || h.after == nil || h.clock == nil || h.stop == nil {
		return zero, ErrRecoveryRequired
	}
	if previous.groups[0] == 0 || previous.groups[1] == 0 || inode == 0 || inode == previous.groups[3] ||
		!bootPattern.MatchString(candidate.bootID) || !previous.units.unchangedPeers(candidate) ||
		!candidate.helper.validInvocation() || previous.units.helperChanged == 0 || previous.units.helperChanged > candidate.helper.started ||
		!candidate.process.pinned() || candidate.process.digest != installed.Agent.SHA256 ||
		!candidate.validServices(installed, candidate.process.pid) || !candidate.sameStoppedStart(candidate, memory) {
		return zero, ErrRecoveryRequired
	}

	before, check := h.before, h.check
	h.before = func(step context.Context) (stoppedUpgradeUnits, error) {
		current, err := before(step)
		if err != nil || !current.sameStoppedStart(candidate, memory) {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		return current, nil
	}
	stable := func(step context.Context) error {
		if upgradeReviewExpired(step) || check(step) != nil || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		if _, err := h.before(step); err != nil || upgradeReviewExpired(step) || check(step) != nil || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if stable(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	journal, err := intent(ctx, stable)
	if err != nil || journal == nil {
		return zero, ErrRecoveryRequired
	}
	h.check = func(step context.Context) error {
		if check(step) != nil || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return journal(step)
	}

	after := h.after
	h.after = func(step context.Context) (stoppedGroupSample, error) {
		current, err := after(step)
		expected := previous.groups
		expected[3] = current.groups[3]
		if err != nil || current.groups != expected || current.groups[3] != 0 && current.groups[3] != inode {
			return zero, ErrRecoveryRequired
		}
		return current, nil
	}
	// The rollback intent already covers dispatch. Never append a forward
	// helper-stopped record while unwinding the failed start.
	h.record = func(step context.Context, verify func(context.Context) error) error {
		return verify(step)
	}
	return h.run(ctx, installed, candidate.process, candidate.bootID)
}
