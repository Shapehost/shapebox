package serviceinstall

import (
	"context"
	"encoding/json"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

type helperHealthReview struct {
	failedProbe func(stoppedUpgradeUnits, uint64)
	clock       func() (uint64, error)
	observe     func(context.Context, string, Plan) (stoppedUpgradeUnits, error)
	cgroup      func() (uint64, uint64, error)
	generation  func(context.Context, int) (hostruntime.GenerationObservation, error)
}

func (h helperHealthReview) verify(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp, original upgradeHelperProcess, from uint64, check func(context.Context) error, record func(context.Context, func(context.Context) error) error) (stoppedUpgradeUnits, string, error) {
	return h.verifyStart(ctx, proof, plan, target, false, original, from, check, record)
}

// The rollback branch retains rollback_intent and never appends a forward
// helper_verified record. Only the delegated cgroup inode may change.
func (h helperHealthReview) verifyRestored(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, original upgradeHelperProcess, from uint64, check func(context.Context) error) (stoppedUpgradeUnits, string, error) {
	return h.verifyStart(ctx, proof, plan, original.executable, true, original, from, check, nil)
}

// from is CLOCK_MONOTONIC in microseconds immediately before the installer
// dispatched the helper start. Never reset that budget on journal writes.
// The resource envelope needs a live node. A stopped resource diagnostic
// cannot stand in for the required generation.
func (h helperHealthReview) verifyStart(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp, restored bool, original upgradeHelperProcess, from uint64, check func(context.Context) error, record func(context.Context, func(context.Context) error) error) (stoppedUpgradeUnits, string, error) {
	var zero stoppedUpgradeUnits
	if upgradeReviewExpired(ctx) || h.clock == nil || h.observe == nil || h.cgroup == nil || h.generation == nil || from == 0 || check == nil || restored != (record == nil) ||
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
	if !ok || installed.Agent.SHA256 != digest {
		return zero, "", ErrRecoveryRequired
	}
	if restored {
		installed, digest = proof.Installed, original.digest
		if installed.Agent.SHA256 != digest || target != original.executable {
			return zero, "", ErrRecoveryRequired
		}
	} else if target.Size != plan.Binding.TargetAgentSize {
		return zero, "", ErrRecoveryRequired
	}
	if !owned() {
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
	// Bracket the probe and any durable append with the same helper and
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
	// Capture only a failed probe of the same running candidate. An
	// uncertain append or an expired observation never grants a stop.
	if !owned() {
		return zero, "", ErrRecoveryRequired
	}
	failed := err != nil || !got.Valid()
	if !failed && (got.Generation.CgroupDevice != dev || got.Generation.CgroupInode != ino) {
		return zero, "", ErrRecoveryRequired
	}
	if !restored && (failed || compareUpgradeReportGeneration(plan, proof, got.Generation) != nil) {
		if h.failedProbe != nil && dev == proof.Generation.CgroupDevice && ino != proof.Generation.CgroupInode && first.helper.validInvocation() && first.helper.started >= from && stable(ctx) == nil {
			h.failedProbe(first, ino)
		}
		return zero, "", ErrRecoveryRequired
	}
	if failed {
		return zero, "", ErrRecoveryRequired
	}
	if restored {
		want := proof.Generation
		if !got.Generation.ValidQualificationGeneration() || ino == want.CgroupInode {
			return zero, "", ErrRecoveryRequired
		}
		want.CgroupInode = ino
		if !reflect.DeepEqual(got.Generation, want) {
			return zero, "", ErrRecoveryRequired
		}
	}
	if stable(ctx) != nil || (!restored && record(ctx, stable) != nil) || stable(ctx) != nil {
		return zero, "", ErrRecoveryRequired
	}
	return first, got.SHA256, nil
}
