package serviceinstall

import "context"

type upgradeSwapReload struct {
	showReload func(context.Context, string) ([]byte, error)
	verify     func(context.Context, string) error
	reload     func(context.Context) error
	observe    func(context.Context, Plan) (rollbackUnits, error)
}

// The writer has synced the replacement files and their directories. Keep
// the same stopped units across verification and the single manager reload.
// A failed command may still have changed systemd's view of the files.
func installedSwapReload() upgradeSwapReload {
	return upgradeSwapReload{
		showReload: showUpgradeReload,
		verify: func(step context.Context, path string) error {
			_, err := command(step, "/usr/bin/systemd-analyze", "verify", path)
			return err
		},
		reload:  func(step context.Context) error { return runSystemctl(step, "daemon-reload") },
		observe: observeRollbackUnits,
	}
}

func (r upgradeSwapReload) run(ctx context.Context, installed Plan, before rollbackUnits, check func(context.Context) error) error {
	return r.runWithFailure(ctx, installed, before, check, nil)
}

// Only a command error qualifies for failure evidence. Losing ownership
// or observing a different service state must stop all writes.
func (r upgradeSwapReload) runWithFailure(ctx context.Context, installed Plan, before rollbackUnits, check func(context.Context) error, failed func()) error {
	if r.showReload == nil || check == nil || r.verify == nil || r.reload == nil || r.observe == nil ||
		!bootPattern.MatchString(before.bootID) || before.nodeChanged == 0 || before.helperChanged == 0 ||
		(before.forwardingChanged != 0) != (installed.Forwarding != nil) {
		return ErrRecoveryRequired
	}
	owned := func() bool {
		return !upgradeReviewExpired(ctx) && check(ctx) == nil && !upgradeReviewExpired(ctx)
	}
	commandFailed := func() error {
		if failed != nil && !upgradeReviewExpired(ctx) {
			failed()
		}
		return ErrRecoveryRequired
	}
	for _, unit := range installationUnits(installed) {
		if !owned() {
			return ErrRecoveryRequired
		}
		if r.verify(ctx, unitPath(unit)) != nil {
			return commandFailed()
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
	if !stable() {
		return ErrRecoveryRequired
	}
	if r.reload(ctx) != nil {
		return commandFailed()
	}
	// Pending changes are expected before reload. A stale result afterwards
	// is uncertainty, never evidence of command failure.
	if !owned() || requireCurrentUnits(ctx, installed, r.showReload) != nil || !stable() {
		return ErrRecoveryRequired
	}
	return nil
}
