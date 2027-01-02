package serviceinstall

import (
	"context"
	"os"
	"strconv"
	"time"
)

type stoppedGroupSample struct {
	units  rollbackUnits
	groups [5]uint64
}

type helperStop struct {
	before      func(context.Context) (stoppedUpgradeUnits, error)
	clock       func() (uint64, error)
	check, stop func(context.Context) error
	after       func(context.Context) (stoppedGroupSample, error)
	record      func(context.Context, func(context.Context) error) error
}

// An interrupted systemctl may leave a pending job. Never dispatch twice,
// infer a stop from the exit status alone or reuse uncertain observations.
func (h helperStop) run(ctx context.Context, installed Plan, original upgradeHelperProcess, boot string) (stoppedGroupSample, error) {
	var zero stoppedGroupSample
	if h.check == nil || h.before == nil || h.after == nil || h.clock == nil || h.stop == nil || h.record == nil || !original.pinned() || original.digest != installed.Agent.SHA256 || !bootPattern.MatchString(boot) {
		return zero, ErrRecoveryRequired
	}
	owned := func(step context.Context) bool {
		return !upgradeReviewExpired(step) && h.check(step) == nil && !upgradeReviewExpired(step)
	}
	if !owned(ctx) {
		return zero, ErrRecoveryRequired
	}
	first, err := h.before(ctx)
	if err != nil || first.bootID != boot || first.process != original || !first.validServices(installed, original.pid) || !owned(ctx) {
		return zero, ErrRecoveryRequired
	}
	second, err := h.before(ctx)
	// The installed observer checks total memory separately on every read.
	first.meminfo, second.meminfo = "", ""
	if err != nil || first != second || !owned(ctx) {
		return zero, ErrRecoveryRequired
	}
	const limit = 40 * time.Second
	step, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	from, err := h.clock()
	if err != nil || from == 0 || first.helper.changed >= from || first.node.changed > from || first.forwarding.changed > from || upgradeReviewExpired(step) || h.stop(step) != nil || upgradeReviewExpired(step) {
		return zero, ErrRecoveryRequired
	}
	if !owned(step) {
		return zero, ErrRecoveryRequired
	}
	sample, err := h.after(step)
	if err != nil || !sample.units.unchangedPeers(first) || sample.groups[0] == 0 || sample.groups[1] == 0 {
		return zero, ErrRecoveryRequired
	}
	now, err := h.clock()
	changed := sample.units.helperChanged
	if err != nil || changed < from || changed > now || now-from >= uint64(limit/time.Microsecond) || upgradeReviewExpired(step) {
		return zero, ErrRecoveryRequired
	}
	cancel()
	stable := func(step context.Context) error {
		if !owned(step) {
			return ErrRecoveryRequired
		}
		current, e := h.after(step)
		if e != nil || current != sample || !owned(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if stable(ctx) != nil || h.record(ctx, stable) != nil || stable(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	return sample, nil
}

func observeStoppedGroups(ctx context.Context, root *os.File, proof upgradeHistoricalProof) (stoppedGroupSample, error) {
	return observeStoppedGroupsFor(ctx, root, proof, proof.Generation.CgroupInode)
}

func observeStoppedGroupsFor(ctx context.Context, root *os.File, proof upgradeHistoricalProof, inode uint64) (stoppedGroupSample, error) {
	var zero stoppedGroupSample
	if !stoppedUpgradeRoot(root) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	units, err := observeRollbackUnits(ctx, proof.Installed)
	if err != nil || units.bootID != proof.Generation.BootID {
		return zero, ErrRecoveryRequired
	}
	ids, err := rollbackGroups(root, proof.Generation.CgroupDevice, units, proof.Installed.Forwarding != nil)
	if err != nil || ids[3] != 0 && ids[3] != inode || !stoppedUpgradeRoot(root) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return stoppedGroupSample{units, ids}, nil
}

// Borrow the original freezer pin from the active writer. Do not recover
// ownership from journal files or issue a second freeze or thaw here.
func stopBeforeSwap(ctx context.Context, freezer *upgradeFreezerPin, original upgradeHelperProcess, proof upgradeHistoricalProof, plan upgradeJournalPlan, in *upgradeCompletionInput, authenticated *upgradeJournalSnapshot, fleet *upgradeFleetWindow, check func(context.Context) error) (*upgradeJournalSnapshot, stoppedGroupSample, error) {
	var zero stoppedGroupSample
	if in == nil || !in.valid(proof) || check == nil || freezer == nil || freezer.device != proof.Generation.CgroupDevice || freezer.inode != proof.Generation.CgroupInode || !stoppedUpgradeRoot(freezer.root) || !in.stage.intact() {
		return nil, zero, ErrRecoveryRequired
	}
	data := in.stage.data
	var advanced *upgradeJournalSnapshot
	dispatched := false
	h := helperStop{
		clock: nodeHealthUsec,
		before: func(step context.Context) (stoppedUpgradeUnits, error) {
			return observeHelperBeforeStop(step, original, proof.Installed, proof.Host.MemoryTotalBytes)
		},
		stop: func(step context.Context) error {
			return fleet.stop(step, func(step context.Context) error {
				dispatched = true
				return runUpgradeUnitJob(step, "stop", helperUnitName)
			})
		},
		after: func(step context.Context) (stoppedGroupSample, error) {
			return observeStoppedGroups(step, freezer.root, proof)
		},
		record: func(step context.Context, stable func(context.Context) error) error {
			next, err := recordHelperStopped(step, in.stage, authenticated, proof, plan, stable, (*os.File).Sync)
			if err != nil {
				return ErrRecoveryRequired
			}
			at, err := in.recordedTime(step, "helper_stopped", next, stable)
			if err != nil {
				return ErrRecoveryRequired
			}
			advanced, err = recordSwapIntent(step, in.stage, next, proof, plan, stable, (*os.File).Sync)
			if err != nil {
				return ErrRecoveryRequired
			}
			intentAt, err := in.recordedTime(step, "swap_intent", advanced, stable)
			if err != nil || intentAt.Before(at) {
				return ErrRecoveryRequired
			}
			in.prior = append(in.prior, at, intentAt)
			return nil
		},
	}
	// Recheck the exact prefix up to dispatch. The append routines take
	// over snapshot verification as soon as the first record is created.
	h.check = func(step context.Context) error {
		if check(step) != nil || !in.stage.intact() || checkDisabledUpgrade(step) != nil {
			return ErrRecoveryRequired
		}
		if !dispatched {
			_, raw, err := nextStartRecord(data, authenticated, proof, plan, 4)
			var intent upgradeJournalStage
			if err != nil || !canonicalUpgradeRecord(string(raw), &intent) || !roomForStart(authenticated.remaining, raw, intent, 4) {
				return ErrRecoveryRequired
			}
			requested, frozen, err := freezer.state()
			if err != nil || requested || frozen {
				return ErrRecoveryRequired
			}
		}
		return nil
	}
	sample, err := h.run(ctx, proof.Installed, original, proof.Generation.BootID)
	if err != nil || advanced == nil {
		return nil, zero, ErrRecoveryRequired
	}
	return advanced, sample, nil
}

func observeHelperBeforeStop(step context.Context, original upgradeHelperProcess, installed Plan, memory uint64) (stoppedUpgradeUnits, error) {
	current, err := observeStoppedUpgrade(step, original.digest, installed)
	if err != nil || !current.sameStoppedStart(current, memory) {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	group, err := boundedMemoryRead("/proc/" + strconv.Itoa(original.pid) + "/cgroup")
	if err != nil || string(group) != "0::"+helperMemoryCgroup+"/supervisor\n" {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	return current, nil
}

func candidateStop(pin *upgradeFreezerPin, proof upgradeHistoricalProof, installed Plan, process upgradeHelperProcess, fleet *upgradeFleetWindow, check func(context.Context) error) helperStop {
	thawed := func() bool {
		requested, frozen, err := pin.state()
		return err == nil && !requested && !frozen
	}
	return helperStop{
		check: check, clock: nodeHealthUsec,
		before: func(step context.Context) (stoppedUpgradeUnits, error) {
			if !thawed() {
				return stoppedUpgradeUnits{}, ErrRecoveryRequired
			}
			current, err := observeHelperBeforeStop(step, process, installed, proof.Host.MemoryTotalBytes)
			if err != nil || !thawed() {
				return stoppedUpgradeUnits{}, ErrRecoveryRequired
			}
			return current, nil
		},
		stop: func(step context.Context) error {
			return fleet.stop(step, func(step context.Context) error {
				return runUpgradeUnitJob(step, "stop", helperUnitName)
			})
		},
		after: func(step context.Context) (stoppedGroupSample, error) {
			return observeStoppedGroupsFor(step, pin.root, proof, pin.inode)
		},
	}
}
