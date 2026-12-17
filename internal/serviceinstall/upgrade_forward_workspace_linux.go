package serviceinstall

import (
	"context"
	"os"
	"time"
)

// The caller owns the freezer and supplies the real admission and process
// observations. A stopped node cannot admit new work during these scans.
// No freezer operation or recovery is authorized by this adapter alone.
func runInstalledForwardFreeze(ctx context.Context, data, dir *os.File, reviewed string, authenticated *upgradeJournalSnapshot, evidence upgradePlanEvidence, helper upgradeHelperProcess, publish func(context.Context) error, w upgradeFreezeWindow) error {
	return withForwardWorkspace(ctx, evidence.Installed, configRoot+"/smoke-profile.json", w, func(bound upgradeFreezeWindow) error {
		return runForwardFreeze(ctx, data, dir, reviewed, authenticated, evidence, helper, time.Now, publish, bound)
	})
}

// Supply the binding drain only after thaw. A new runtime or checkpoint
// during the final generation observation contradicts closed admission.
func withForwardWorkspace(ctx context.Context, installed Plan, path string, w upgradeFreezeWindow, run func(upgradeFreezeWindow) error) error {
	if run == nil || w.drained != nil || w.revalidate == nil {
		return ErrRecoveryRequired
	}
	return withPinnedUpgradeWorkspace(ctx, installed, path, func(drain func(context.Context) error, stable func() bool) error {
		if check := w.check; check != nil {
			w.check = func(step context.Context) error {
				if !stable() || upgradeReviewExpired(step) || check(step) != nil || !stable() || upgradeReviewExpired(step) {
					return ErrRecoveryRequired
				}
				return nil
			}
		}
		revalidate := w.revalidate
		w.drained = drain
		w.revalidate = func(step context.Context) error {
			if upgradeReviewExpired(step) || revalidate(step) != nil || drain(step) != nil {
				return ErrRecoveryRequired
			}
			return nil
		}
		return run(w)
	})
}
