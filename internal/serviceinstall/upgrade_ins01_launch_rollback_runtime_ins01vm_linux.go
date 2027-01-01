//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package serviceinstall

import "context"

// Private rehearsal evidence only. Keep this out of the signed generation,
// the installed receipt and the existing owner response. These two samples
// do not describe the interval between them or processes outside this tree.
type INS01RollbackRuntimeReport struct {
	Version                                    int
	PlanSHA256, ReceiptSHA256, InventorySHA256 string
	Source, Restored                           INS01RollbackRuntimeSample
}

type INS01RollbackRuntimeSample = INS01RuntimeSample
type INS01RollbackRuntimeGroup = INS01RuntimeGroup

func (d *ins01LaunchDraft) rollbackRuntimeBefore(ctx context.Context) (INS01RollbackRuntimeSample, error) {
	if d == nil {
		return INS01RollbackRuntimeSample{}, ErrRecoveryRequired
	}
	return d.sourceRuntimeSample(ctx, d.source, d.scope.generation)
}

// Only the joined supervisor has the final independent comparison, restored
// process pins and settled inventory. A failed sample cannot publish a pair.
func (s *ins01LaunchSession) rollbackRuntimeAfter(ctx context.Context, before INS01RollbackRuntimeSample, out INS01RollbackResult) (INS01RollbackRuntimeReport, error) {
	var zero INS01RollbackRuntimeReport
	if s == nil || s.timeline == nil || s.timeline.draft == nil || s.barrier == nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	d, m := s.timeline.draft, &s.barrier.rollback
	pin, live, c := m.readback.Load(), m.restored.Load(), m.comparison.Load()
	if pin == nil || live == nil || c == nil || !pin.registration.Valid() || c.start.Registration != pin.registration ||
		out.Plan != d.reviewed || out.Plan != pin.registration.Binding.PlanSHA256 || !validHash(out.Inventory) ||
		out.Receipt != pin.digest || !validHash(out.Receipt) || out.Generation != pin.registration.Generation ||
		before.GenerationSHA256 != pin.registration.SourceGeneration || before.GenerationSHA256 != d.scope.generation ||
		before.UnitsSHA256 != d.source.stageUnitsDigest() || before.NodeInvocation != c.start.SourceInvocation ||
		!c.start.Source.Valid() || c.start.Source.SHA256 != before.GenerationSHA256 ||
		!c.restored.Valid() || c.restored.SHA256 != out.Generation || !s.timeline.holds(ctx) {
		return zero, ErrRecoveryRequired
	}
	after, err := d.sourceRuntimeSample(ctx, *live, out.Generation)
	if err != nil || !before.followedBy(after, d.source, *live) || !s.timeline.holds(ctx) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return INS01RollbackRuntimeReport{Version: 1, PlanSHA256: out.Plan, ReceiptSHA256: out.Receipt,
		InventorySHA256: out.Inventory, Source: before, Restored: after}, nil
}

func (a INS01RuntimeSample) followedBy(b INS01RuntimeSample, first, last runningUpgradeUnits) bool {
	return a.InstallationSHA256 == b.InstallationSHA256 && a.ExecutableSHA256 == b.ExecutableSHA256 &&
		a.sameRuntimeControls(b, first, last)
}
