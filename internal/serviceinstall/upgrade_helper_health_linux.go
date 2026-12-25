package serviceinstall

import (
	"context"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

type helperHealthReview struct {
	clock      func() (uint64, error)
	observe    func(context.Context, string, Plan) (stoppedUpgradeUnits, error)
	cgroup     func() (uint64, uint64, error)
	generation func(context.Context, int) (hostruntime.GenerationObservation, error)
}

// from is CLOCK_MONOTONIC in microseconds immediately before the installer
// dispatched the helper start. Never reset that budget on journal writes.
// The resource envelope needs a live node. A stopped resource diagnostic
// cannot stand in for the required generation.
func (h helperHealthReview) verify(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp, original upgradeHelperProcess, from uint64, check func(context.Context) error, record func(context.Context, func(context.Context) error) error) (stoppedUpgradeUnits, string, error) {
	var zero stoppedUpgradeUnits
	if upgradeReviewExpired(ctx) || h.clock == nil || h.observe == nil || h.cgroup == nil || h.generation == nil || from == 0 || check == nil || record == nil ||
		!original.pinned() || original.digest != proof.Generation.HelperSHA256 || proof.Generation.ResourceEnvelope != nil || proof.Installed.Config.ResourceEnvelope {
		return zero, "", ErrRecoveryRequired
	}
	const budget = helperBudgetUsec
	last := from
	tick := func() bool {
		now, err := h.clock()
		if err != nil || now < last || now-from >= budget {
			return false
		}
		last = now
		return true
	}
	if !tick() {
		return zero, "", ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(budget-(last-from))*time.Microsecond)
	defer cancel()
	owned := func() bool {
		return !upgradeReviewExpired(ctx) && tick() && check(ctx) == nil && !upgradeReviewExpired(ctx) && tick()
	}
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || plan.Version != 1 || validateUpgradePlanAuthority(plan.Binding, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil {
		return zero, "", ErrRecoveryRequired
	}
	installed, ok := upgradedPlan(proof.Installed, proof.Manifest)
	digest := plan.Binding.TargetAgentSHA256
	if !ok || installed.Agent.SHA256 != digest || target.Size != plan.Binding.TargetAgentSize || !owned() {
		return zero, "", ErrRecoveryRequired
	}
	first, err := h.observe(ctx, digest, installed)
	if err != nil || !owned() || !first.validServices(installed, first.process.pid) || !first.process.pinned() || first.process.executable != target ||
		first.process.digest != digest || first.process.start <= original.start || first.bootID != proof.Generation.BootID ||
		first.node.changed > from || first.forwarding.changed > from || first.helper.changed < from || first.helper.changed > last || !first.sameStoppedStart(first, proof.Host.MemoryTotalBytes) {
		return zero, "", ErrRecoveryRequired
	}
	dev, ino, err := h.cgroup()
	if err != nil || dev == 0 || ino == 0 || !owned() {
		return zero, "", ErrRecoveryRequired
	}
	got, err := h.generation(ctx, first.process.pid)
	if err != nil || !owned() || !got.Valid() || got.Generation.CgroupDevice != dev || got.Generation.CgroupInode != ino || compareUpgradeReportGeneration(plan, proof, got.Generation) != nil {
		return zero, "", ErrRecoveryRequired
	}
	// Bracket the probe and the durable append with the same helper and
	// delegated cgroup. The memory counters may legitimately fluctuate.
	stable := func(step context.Context) error {
		if upgradeReviewExpired(step) || !owned() {
			return ErrRecoveryRequired
		}
		next, err := h.observe(ctx, digest, installed)
		if err != nil || !next.sameStoppedStart(first, proof.Host.MemoryTotalBytes) {
			return ErrRecoveryRequired
		}
		d, i, err := h.cgroup()
		if err != nil || d != dev || i != ino || !owned() {
			return ErrRecoveryRequired
		}
		return nil
	}
	if stable(ctx) != nil || record(ctx, stable) != nil || stable(ctx) != nil {
		return zero, "", ErrRecoveryRequired
	}
	return first, got.SHA256, nil
}
