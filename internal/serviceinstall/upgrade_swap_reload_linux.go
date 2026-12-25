package serviceinstall

import "context"

type upgradeSwapReload struct {
	verify  func(context.Context, string) error
	reload  func(context.Context) error
	observe func(context.Context, Plan) (rollbackUnits, error)
}

// The writer has synced the replacement files and their directories. Keep
// the same stopped units across verification and the single manager reload.
// A failed command may still have changed systemd's view of the files.
func reloadUpgradeSwap(ctx context.Context, installed Plan, before rollbackUnits, check func(context.Context) error) error {
	r := upgradeSwapReload{
		verify: func(step context.Context, path string) error {
			_, err := command(step, "/usr/bin/systemd-analyze", "verify", path)
			return err
		},
		reload:  func(step context.Context) error { return runSystemctl(step, "daemon-reload") },
		observe: observeRollbackUnits,
	}
	return r.run(ctx, installed, before, check)
}

func (r upgradeSwapReload) run(ctx context.Context, installed Plan, before rollbackUnits, check func(context.Context) error) error {
	if check == nil || r.verify == nil || r.reload == nil || r.observe == nil ||
		!bootPattern.MatchString(before.bootID) || before.nodeChanged == 0 || before.helperChanged == 0 ||
		(before.forwardingChanged != 0) != (installed.Forwarding != nil) {
		return ErrRecoveryRequired
	}
	owned := func() bool {
		return !upgradeReviewExpired(ctx) && check(ctx) == nil && !upgradeReviewExpired(ctx)
	}
	for _, unit := range installationUnits(installed) {
		if !owned() || r.verify(ctx, unitPath(unit)) != nil {
			return ErrRecoveryRequired
		}
	}
	// The observation also checks FragmentPath, DropInPaths and pending
	// jobs. The forwarding oneshot, when present, must not run again.
	stable := func() bool {
		if !owned() {
			return false
		}
		current, err := r.observe(ctx, installed)
		return err == nil && current == before && owned()
	}
	if !stable() || r.reload(ctx) != nil || !stable() {
		return ErrRecoveryRequired
	}
	return nil
}
