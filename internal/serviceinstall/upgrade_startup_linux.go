package serviceinstall

import "context"

// A disabled unit may still have a dependency that starts it, or a stale
// enablement link unknown to the running manager. Keep both views under
// the independent owner's exclusion. This does not block manual starts.
func checkDisabledUpgrade(ctx context.Context) error {
	if upgradeReviewExpired(ctx) || checkUpgradeStartupDisk(func() error {
		return checkUpgradeStartupManager(ctx)
	}) != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// Check before dispatch. The authorized start itself will create a job.
// A refusal must never prevent stopping a unit during cleanup.
func runUpgradeUnitJob(ctx context.Context, action, unit string) error {
	if action == "start" && checkDisabledUpgrade(ctx) != nil {
		return ErrRecoveryRequired
	}
	return dispatchUpgradeUnitJob(ctx, action, unit, runBoundedServiceCommand)
}
