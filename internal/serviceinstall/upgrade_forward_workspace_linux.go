package serviceinstall

import (
	"context"
	"os"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
)

// The caller must hold exclusive freezer control continuously and
// recheck that same authority in exclusive, including during cleanup.
// No freezer operation or recovery is authorized by this adapter alone.
func runInstalledForwardFreeze(ctx context.Context, data, dir *os.File, reviewed string, authenticated *upgradeJournalSnapshot, evidence upgradePlanEvidence, helper upgradeHelperProcess, publish func(context.Context) error, exclusive func(context.Context) error) error {
	if upgradeReviewExpired(ctx) || exclusive == nil || publish == nil || !helper.pinned() {
		return ErrRecoveryRequired
	}
	root, err := os.Open("/sys/fs/cgroup")
	if err != nil {
		return ErrRecoveryRequired
	}
	defer root.Close()
	const path = releaseRoot + "/releases"
	if rootPath(path, true) != nil {
		return ErrRecoveryRequired
	}
	releases, err := os.Open(path)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer releases.Close()
	intact := func() bool {
		held, err := releases.Stat()
		named, statErr := os.Lstat(path)
		return err == nil && statErr == nil && held.IsDir() && os.SameFile(held, named) && rootPath(path, true) == nil && stoppedUpgradeRoot(root)
	}
	if !intact() {
		return ErrRecoveryRequired
	}
	observe := func(step context.Context) (stoppedUpgradeUnits, error) {
		if !intact() {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		o, err := observeStoppedUpgrade(step, helper.digest, evidence.Installed.Forwarding != nil)
		if err != nil || !intact() {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		return o, nil
	}
	inventory := func(step context.Context, control string) error {
		return inspectFrozenUpgradeLocked(step, root, releases, evidence.Generation, helper, control)
	}
	g := evidence.Generation
	if !g.ValidQualificationGeneration() || g.HelperSHA256 != helper.digest || exclusive(ctx) != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	pin, err := pinUpgradeFreezer(root, g.CgroupDevice, g.CgroupInode)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer pin.close()
	verify := func(step context.Context) error {
		if upgradeReviewExpired(step) || !intact() || !pin.intact() || exclusive(step) != nil || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		current, err := observeUpgradeHelper(step, int(releases.Fd()), helper.pid, helper.digest)
		if err != nil || current != helper {
			return ErrRecoveryRequired
		}
		group, err := boundedMemoryRead("/proc/" + strconv.Itoa(helper.pid) + "/cgroup")
		if err != nil || string(group) != "0::"+helperMemoryCgroup+"/supervisor\n" || !intact() || !pin.intact() || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	control := upgradeFreezerControl{state: pin.state, write: pin.write, verify: verify}
	w := control.window()
	observed, err := bindForwardObservations(root, evidence, helper, observe, inventory, stoppedHelperProbe, installer.Observe, time.Now, w)
	if err != nil {
		return ErrRecoveryRequired
	}
	return withForwardWorkspace(ctx, evidence.Installed, configRoot+"/smoke-profile.json", observed, func(bound upgradeFreezeWindow) error {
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
		// Even a named refusal must still describe the original stopped node.
		w.drained = func(step context.Context) error {
			err := drain(step)
			if upgradeReviewExpired(step) || w.check != nil && w.check(step) != nil {
				return ErrRecoveryRequired
			}
			// A service observation may block while nested files change
			// without changing the pinned workspace directory itself.
			if err == nil && w.check != nil && drain(step) != nil {
				return ErrRecoveryRequired
			}
			return err
		}
		w.revalidate = func(step context.Context) error {
			if upgradeReviewExpired(step) || revalidate(step) != nil || w.drained(step) != nil {
				return ErrRecoveryRequired
			}
			return nil
		}
		return run(w)
	})
}
