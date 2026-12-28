package serviceinstall

import (
	"context"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

type runningReportReview struct {
	observe    func(context.Context, Plan, string) (runningUpgradeUnits, error)
	generation func(context.Context, int) (hostruntime.GenerationObservation, error)
}

// Only the authenticated journal and the independently pinned executable
// select the target. Sample both processes on each side of the node-UID GET.
func (r runningReportReview) compare(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp) (string, error) {
	return r.compareDuring(ctx, proof, plan, target, nil)
}

func (r runningReportReview) compareDuring(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, target upgradeJournalStamp, inspect func(runningUpgradeUnits) error) (string, error) {
	if r.observe == nil || r.generation == nil || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	digest := plan.Binding.TargetAgentSHA256
	installed, ok := upgradedPlan(proof.Installed, proof.Manifest)
	if !ok || installed.Agent.SHA256 != digest || target.Size != plan.Binding.TargetAgentSize {
		return "", ErrRecoveryRequired
	}
	return r.compareProcesses(ctx, installed, proof.Generation.BootID, target, func(g hostruntime.GenerationObservation) bool {
		return compareUpgradeReportGeneration(plan, proof, g.Generation) == nil
	}, inspect)
}
func (r runningReportReview) compareProcesses(ctx context.Context, installed Plan, boot string, target upgradeJournalStamp, accept func(hostruntime.GenerationObservation) bool, inspect func(runningUpgradeUnits) error) (string, error) {
	if r.observe == nil || r.generation == nil || accept == nil || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	digest := installed.Agent.SHA256
	before, err := r.observe(ctx, installed, digest)
	if err != nil || upgradeReviewExpired(ctx) || before.bootID != boot || !before.node.validInvocation() ||
		before.process.pid != before.helper.MainPID || before.nodeProcess.pid != before.node.MainPID ||
		before.process.pid == before.nodeProcess.pid {
		return "", ErrRecoveryRequired
	}
	for _, process := range []upgradeHelperProcess{before.process, before.nodeProcess} {
		if !process.pinned() || process.executable != target || process.digest != digest {
			return "", ErrRecoveryRequired
		}
	}
	got, err := r.generation(ctx, before.process.pid)
	if err != nil || upgradeReviewExpired(ctx) || !got.Valid() ||
		got.Generation.CgroupDevice != before.cgroupDevice || got.Generation.CgroupInode != before.cgroupInode ||
		!accept(got) {
		return "", ErrRecoveryRequired
	}
	if inspect != nil && (inspect(before) != nil || upgradeReviewExpired(ctx)) {
		return "", ErrRecoveryRequired
	}
	after, err := r.observe(ctx, installed, digest)
	if err != nil || after != before || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	return got.SHA256, nil
}
