package serviceinstall

import (
	"context"
	"sync/atomic"
	"time"
)

// Only the installed rehearsal attaches a trace. Record the innermost
// refusal once, before the stop deadline is canceled. Neither the decision
// nor the error returned to the caller depends on the trace.
type admissionTraceKey struct{}
type admissionTrace struct{ first atomic.Pointer[string] }

func refuseAdmission(ctx context.Context, point string) error {
	if ctx != nil {
		if t, _ := ctx.Value(admissionTraceKey{}).(*admissionTrace); t != nil {
			switch ctx.Err() {
			case context.DeadlineExceeded:
				point = "child-stop-timeout"
			case context.Canceled:
				point = "child-stop-canceled"
			}
			t.first.CompareAndSwap(nil, &point)
		}
	}
	return ErrRecoveryRequired
}

func stoppedDrift(ctx context.Context, first, next stoppedUpgradeUnits) error {
	switch {
	case first.node.control != next.node.control:
		return refuseAdmission(ctx, "child-stop-cgroup")
	case first.node != next.node:
		return refuseAdmission(ctx, "child-stop-transition")
	case first.helper != next.helper || first.forwarding != next.forwarding || first.process != next.process || first.bootID != next.bootID:
		return refuseAdmission(ctx, "child-stop-helper")
	case first.nodeMemory != next.nodeMemory:
		return refuseAdmission(ctx, "child-stop-properties")
	default:
		return refuseAdmission(ctx, "child-stop-memory")
	}
}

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
		upgradeReviewExpired(ctx) {
		return zero, refuseAdmission(ctx, "child-stop-clock")
	}
	if h.stop(ctx) != nil {
		return zero, refuseAdmission(ctx, "child-stop-job")
	}
	if !owned(ctx) {
		return zero, refuseAdmission(ctx, "child-stop-authority")
	}
	first, err := h.after(ctx)
	if err != nil {
		return zero, refuseAdmission(ctx, "child-stop-first")
	}
	if !first.validServices(installed, original.pid) {
		return zero, refuseAdmission(ctx, "child-stop-services")
	}
	if !first.sameStartHelper(live) {
		return zero, refuseAdmission(ctx, "child-stop-helper")
	}
	if first.node.changed < from {
		return zero, refuseAdmission(ctx, "child-stop-early")
	}
	until, err := h.clock()
	if err != nil || until < first.node.changed || until-from >= uint64(budget/time.Microsecond) {
		return zero, refuseAdmission(ctx, "child-stop-clock")
	}
	if !owned(ctx) {
		return zero, refuseAdmission(ctx, "child-stop-authority")
	}

	// Keep the helper and forwarding observations fixed through publication.
	// Only the volatile memory counters may differ between stopped samples.
	stable := func(step context.Context) error {
		if upgradeReviewExpired(step) || !owned(ctx) {
			return refuseAdmission(step, "child-stop-authority")
		}
		next, err := h.after(ctx)
		if err != nil {
			return refuseAdmission(ctx, "child-stop-recheck")
		}
		if !next.sameStoppedStart(first, proof.Host.MemoryTotalBytes) {
			return stoppedDrift(ctx, first, next)
		}
		if !owned(ctx) || upgradeReviewExpired(step) {
			return refuseAdmission(step, "child-stop-authority")
		}
		return nil
	}
	if stable(ctx) != nil || h.record(ctx, stable) != nil || stable(ctx) != nil {
		return zero, refuseAdmission(ctx, "child-stop-record")
	}
	return first, nil
}
