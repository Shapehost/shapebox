package serviceinstall

import (
	"context"
	"time"
)

type admissionStop struct {
	before func(context.Context) (runningUpgradeUnits, error)
	check  func(context.Context) error
	clock  func() (uint64, error)
	stop   func(context.Context) error
	after  func(context.Context) (stoppedUpgradeUnits, error)
	record func(context.Context, func(context.Context) error) error
}

// Stop only the observed node under the caller's service locks. An uncertain
// dispatch leaves the staged attempt for recovery. Never retry the command.
func (h admissionStop) run(ctx context.Context, proof upgradeHistoricalProof, original upgradeHelperProcess) (stoppedUpgradeUnits, error) {
	var zero stoppedUpgradeUnits
	g, installed := proof.Generation, proof.Installed
	if upgradeReviewExpired(ctx) || h.before == nil || h.check == nil || h.clock == nil || h.stop == nil || h.after == nil || h.record == nil ||
		!original.pinned() || !validHash(original.digest) || original.digest != g.HelperSHA256 || original.digest != installed.Agent.SHA256 ||
		!bootPattern.MatchString(g.BootID) || g.CgroupDevice == 0 || g.CgroupInode == 0 {
		return zero, ErrRecoveryRequired
	}
	owned := func(step context.Context) bool {
		return !upgradeReviewExpired(step) && h.check(step) == nil && !upgradeReviewExpired(step)
	}
	if !owned(ctx) {
		return zero, ErrRecoveryRequired
	}
	live, err := h.before(ctx)
	if err != nil || live.bootID != g.BootID || live.cgroupDevice != g.CgroupDevice || live.cgroupInode != g.CgroupInode ||
		live.process != original || !live.node.validInvocation() || !live.nodeProcess.pinned() || live.nodeProcess.pid == original.pid ||
		live.nodeProcess.digest != original.digest || live.nodeProcess.executable != original.executable || !owned(ctx) {
		return zero, ErrRecoveryRequired
	}
	node, helper, forwarding := expectedStoppedUnits(installed)
	node.ActiveState, node.SubState, node.MainPID = "active", "running", live.nodeProcess.pid
	helper.MainPID = original.pid
	if live.node.ServiceState != node || live.node.control != nodeMemoryCgroup || live.helper.ServiceState != helper ||
		live.helper.control != helperMemoryCgroup || live.helper.changed == 0 || live.forwarding.ServiceState != forwarding ||
		(installed.Forwarding == nil) != (live.forwarding.changed == 0) {
		return zero, ErrRecoveryRequired
	}
	last, err := h.before(ctx)
	if err != nil || last != live || !owned(ctx) {
		return zero, ErrRecoveryRequired
	}

	const budget = 30 * time.Second
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	from, err := h.clock()
	if err != nil || from == 0 || live.node.changed > from || live.helper.changed > from || live.forwarding.changed > from ||
		upgradeReviewExpired(ctx) || h.stop(ctx) != nil || !owned(ctx) {
		return zero, ErrRecoveryRequired
	}
	first, err := h.after(ctx)
	if err != nil || !first.validServices(installed, original.pid) || !first.sameStartHelper(live) || first.node.changed < from {
		return zero, ErrRecoveryRequired
	}
	until, err := h.clock()
	if err != nil || until < first.node.changed || until-from >= uint64(budget/time.Microsecond) || !owned(ctx) {
		return zero, ErrRecoveryRequired
	}

	// Keep the helper and forwarding observations fixed through publication.
	// Only the volatile memory counters may differ between stopped samples.
	stable := func(step context.Context) error {
		if upgradeReviewExpired(step) || !owned(ctx) {
			return ErrRecoveryRequired
		}
		next, err := h.after(ctx)
		if err != nil || !next.sameStoppedStart(first, proof.Host.MemoryTotalBytes) || !owned(ctx) || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if stable(ctx) != nil || h.record(ctx, stable) != nil || stable(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	return first, nil
}
