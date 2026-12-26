package serviceinstall

import (
	"context"
	"os"
	"reflect"
)

// The intent publisher has already returned under the same service locks.
// Do not treat an interrupted release as a source or a successful stage.
func (h *freezeHandoff) stageTarget(ctx context.Context, roots *upgradeServiceRoots, before *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, helper upgradeHelperProcess, in *upgradeCompletionInput, control *upgradeFreezerControl, timer *upgradeReviewClock, published *upgradeJournalSnapshot) error {
	data := roots.data
	intent, err := liveAdmissionPrefix(data, before, proof, plan, 1)
	if err != nil || !reflect.DeepEqual(intent, published) || h.checkStaged(ctx, *in, proof, plan, helper, roots, intent) != nil {
		return ErrRecoveryRequired
	}
	files := upgradeFormFiles{backups: in.backups, units: roots.units.pin, config: roots.config.pin, forwarding: proof.Installed.Forwarding != nil}
	forms, err := files.scan(ctx)
	if err != nil {
		return ErrRecoveryRequired
	}
	dir := intent.attempts[len(intent.attempts)-1]
	records := intent.records[dir]
	if _, err := compareUpgradeFileRecords(proof, records, in.initial, forms.files[0], forms.files[1], false); err != nil {
		return ErrRecoveryRequired
	}
	original, err := observeRunningUpgrade(ctx, proof.Installed, helper.digest)
	if err != nil || original.process != helper || original.bootID != proof.Generation.BootID || original.cgroupDevice != proof.Generation.CgroupDevice || original.cgroupInode != proof.Generation.CgroupInode {
		return ErrRecoveryRequired
	}
	check := func(step context.Context) error {
		if !in.stage.intact() || h.checkLiveIdentity(step, roots, proof, plan) != nil {
			return ErrRecoveryRequired
		}
		if _, _, e := files.confirm(step, forms); e != nil {
			return ErrRecoveryRequired
		}
		frozen, e := control.observe(step, false)
		if e != nil || frozen || timer.sample().IsZero() {
			return ErrRecoveryRequired
		}
		return timer.check(step, plan.Authorization.Payload.ExpiresAt, proof.CertificateExpires)
	}
	writing := func(step context.Context) error {
		if check(step) != nil {
			return ErrRecoveryRequired
		}
		current, e := scanUpgradeRecords(data)
		if e != nil || !reflect.DeepEqual(current, intent) {
			return ErrRecoveryRequired
		}
		return nil
	}
	b := plan.Binding
	target, err := stageUpgradeRelease(ctx, h.opt, h.source, proof.Installed, b.TargetAgentSHA256, b.TargetAgentSize, writing, (*os.File).Sync)
	if err != nil {
		return ErrRecoveryRequired
	}
	releases := interruptedReleases{opt: h.opt}
	pins, err := releases.scanRecords(ctx, helper.digest, dir[5:], records, true)
	if err != nil || !pins.targetPresent || pins.target[1] != target || pins.installed[1] != helper.executable {
		return ErrRecoveryRequired
	}
	stable := func(step context.Context) error {
		live, e := observeRunningUpgrade(step, proof.Installed, helper.digest)
		if e != nil || live != original || check(step) != nil {
			return ErrRecoveryRequired
		}
		current, e := releases.scanRecords(step, helper.digest, dir[5:], records, false)
		if e != nil || current != pins {
			return ErrRecoveryRequired
		}
		return nil
	}
	advanced, err := recordStaged(ctx, in.stage, intent, proof, plan, stable, (*os.File).Sync)
	if err != nil || stable(ctx) != nil {
		return ErrRecoveryRequired
	}
	current, err := stagedAdmission(data, before, proof, plan)
	if err != nil || !reflect.DeepEqual(current, advanced) {
		return ErrRecoveryRequired
	}
	at, err := in.recordedTime(ctx, "staged", advanced, stable)
	if err != nil {
		return ErrRecoveryRequired
	}
	in.prior = append(in.prior, at)
	if !in.validObservations(proof) {
		return ErrRecoveryRequired
	}
	h.target = target
	return nil
}
