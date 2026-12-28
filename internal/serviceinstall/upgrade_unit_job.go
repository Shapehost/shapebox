package serviceinstall

import "context"

// Refuse to replace conflicting queued jobs. Compatible jobs can still merge,
// and other writers can act after dispatch, so the upgrade still needs its
// independent exclusivity check.
func runUpgradeUnitJob(ctx context.Context, action, unit string) error {
	return dispatchUpgradeUnitJob(ctx, action, unit, runBoundedServiceCommand)
}

func dispatchUpgradeUnitJob(ctx context.Context, action, unit string, run func(context.Context, string, ...string) ([]byte, error)) error {
	if run == nil || upgradeReviewExpired(ctx) || (unit != nodeUnitName && unit != helperUnitName) {
		return ErrRecoveryRequired
	}
	const binary = "/usr/bin/systemctl"
	switch action {
	case "start":
		// Select the notify timeout before adding the job mode option.
		step, cancel := commandContext(ctx, binary, action, unit)
		defer cancel()
		ctx = step
	case "stop":
		// Preserve the caller's node or helper stop budget.
		if _, ok := ctx.Deadline(); !ok {
			return ErrRecoveryRequired
		}
	default:
		return ErrRecoveryRequired
	}
	_, err := run(ctx, binary, "--job-mode=fail", action, unit)
	return err
}
