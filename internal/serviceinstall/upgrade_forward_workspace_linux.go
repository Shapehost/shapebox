package serviceinstall

import (
	"context"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
)

// The caller must hold exclusive freezer control continuously and
// recheck that same authority in exclusive, including during cleanup.
// The caller holds DATA and supplies independent directory pins. Neither
// callback may reacquire the unit or configuration locks held here.
// No freezer operation or recovery is authorized by this adapter alone.
func runInstalledForwardFreeze(ctx context.Context, data, dir, units, config *os.File, reviewed string, authenticated *upgradeJournalSnapshot, evidence upgradePlanEvidence, helper upgradeHelperProcess, publish func(context.Context) error, exclusive func(context.Context) error) error {
	if authenticated == nil || upgradeReviewExpired(ctx) || exclusive == nil || publish == nil || !helper.pinned() {
		return ErrRecoveryRequired
	}
	services, err := lockUpgradeServiceRoots(data, units, config, TeardownUnitDir, configRoot)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer services.close()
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
		return err == nil && statErr == nil && held.IsDir() && os.SameFile(held, named) && rootPath(path, true) == nil && stoppedUpgradeRoot(root) && services.intact()
	}
	if !intact() {
		return ErrRecoveryRequired
	}
	observe := func(step context.Context) (stoppedUpgradeUnits, error) {
		if !intact() {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		o, err := observeStoppedUpgrade(step, helper.digest, evidence.Installed)
		if err != nil || !intact() {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		return o, nil
	}
	inventory := func(step context.Context, control string) error {
		return inspectFrozenUpgradeLocked(step, root, releases, evidence.Generation, helper, control)
	}
	g := evidence.Generation
	if !g.ValidQualificationGeneration() || g.HelperSHA256 != helper.digest || exclusive(ctx) != nil || !intact() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	pin, err := pinUpgradeFreezer(root, g.CgroupDevice, g.CgroupInode)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer pin.close()
	verify := func(step context.Context) error {
		if upgradeReviewExpired(step) || !intact() || !pin.intact() || exclusive(step) != nil || !services.intact() || upgradeReviewExpired(step) {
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
	// The controller samples immediately after its journal barrier. Check
	// the service locks before that final kernel read for freeze and thaw.
	state := func() (bool, bool, error) {
		if !services.intact() {
			return false, false, ErrRecoveryRequired
		}
		return pin.state()
	}
	control := upgradeFreezerControl{state: state, write: pin.write, verify: verify}
	w := control.window()
	observed, err := bindForwardObservations(root, evidence, helper, observe, inventory, stoppedHelperProbe, installer.Observe, time.Now, w)
	if err != nil {
		return ErrRecoveryRequired
	}
	_, hadJournal := authenticated.stamps[data.Name()+"/service-upgrade"]
	publishLocked := func(step context.Context) error {
		if !intact() || upgradeReviewExpired(step) || publish(step) != nil || !services.afterPublish(!hadJournal) || !intact() || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	err = withForwardWorkspace(ctx, evidence.Installed, configRoot+"/smoke-profile.json", observed, func(bound upgradeFreezeWindow) error {
		return runForwardFreeze(ctx, data, dir, reviewed, authenticated, evidence, helper, time.Now, publishLocked, bound)
	})
	if !intact() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return err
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
		// Both the service check and final revalidation can outlast the grant.
		revalidate := w.revalidate
		// Even a named refusal must still describe the original stopped node.
		w.drained = func(step context.Context) error {
			if !w.forwardAllowed(step) {
				return ErrRecoveryRequired
			}
			err := drain(step)
			if upgradeReviewExpired(step) || w.check != nil && w.check(step) != nil {
				return ErrRecoveryRequired
			}
			if w.check == nil {
				return err
			}
			// A service observation may block while nested files change
			// without changing the pinned workspace directory itself.
			var want error
			switch {
			case errors.Is(err, ErrUpgradeCheckpointDependency):
				want = ErrUpgradeCheckpointDependency
			case errors.Is(err, ErrUpgradeRuntimeNotDrained):
				want = ErrUpgradeRuntimeNotDrained
			case err != nil:
				return ErrRecoveryRequired
			}
			// Retry guidance is valid only if the same refusal still applies.
			if !w.forwardAllowed(step) {
				return ErrRecoveryRequired
			}
			err = drain(step)
			if !errors.Is(err, want) {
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
