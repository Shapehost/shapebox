package serviceinstall

import (
	"context"
	"io"
	"os"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Publish the reviewed plan, preserve the original forms and only then
// commit intent. The caller has independently checked the proposal and
// holds the service locks and exclusive control throughout.
func (h *freezeHandoff) publishIntent(ctx context.Context, roots *upgradeServiceRoots, before *upgradeJournalSnapshot, reviewed string, evidence upgradePlanEvidence, plan upgradeJournalPlan, helper upgradeHelperProcess, control *upgradeFreezerControl, timer *upgradeReviewClock) (upgradeCompletionInput, upgradeHistoricalProof, *upgradeJournalSnapshot, error) {
	var zero upgradeCompletionInput
	fail := func() (upgradeCompletionInput, upgradeHistoricalProof, *upgradeJournalSnapshot, error) {
		return zero, upgradeHistoricalProof{}, nil, ErrRecoveryRequired
	}
	data := roots.data
	in := h.input
	b := plan.Binding
	parent := h.backupRoot
	digest := hash([]byte(reviewed))
	if h.certificate == [32]byte{} || len(h.nodeCA) > nodepki.MaxPEMBytes || hash(h.nodeCA) != evidence.Installed.NodeCA.SHA256 || timer.sample().IsZero() || parent.Name() != data.Name()+"/service-upgrade-backups" || !rollbackRootMatches(parent, parent.Name()) || !rollbackRootMatches(h.opt, "/opt") || !in.pins.matches(evidence) || in.pins.manifestSHA256 == b.ManifestSHA256 {
		return fail()
	}
	if !in.support.allows(in.pins, evidence, plan) || evidence.Installed.Config.Installer.EnableService || checkDisabledUpgrade(ctx) != nil {
		return fail()
	}
	if !in.pins.sourceWithoutCompat && (in.stageClock == nil || !h.rollback.eligible(in.pins, evidence, plan)) {
		return fail()
	}
	if _, _, ok := in.pins.target(evidence, in.initial); !ok {
		return fail()
	}
	var st unix.Stat_t
	if unix.Fstat(int(parent.Fd()), &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 || unix.Fstatat(int(parent.Fd()), digest, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return fail()
	}
	source := int(h.source.Fd())
	if unix.Fstat(source, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size != b.TargetAgentSize || st.Nlink != 1 || st.Uid != 0 || st.Mode&0022 != 0 || streamUpgradeAgent(ctx, h.source, io.Discard, b.TargetAgentSHA256, b.TargetAgentSize) != nil {
		return fail()
	}
	sourcePin := interruptedStamp(st)
	dest, err := upgradeDestination(ctx, h.opt, evidence.Installed, b.TargetAgentSHA256, true)
	if err != nil || dest.installed[1] != helper.executable {
		return fail()
	}
	live, err := observeRunningUpgrade(ctx, evidence.Installed, helper.digest)
	g := evidence.Generation
	if err != nil || live.process != helper || live.bootID != g.BootID || live.cgroupDevice != g.CgroupDevice || live.cgroupInode != g.CgroupInode {
		return fail()
	}
	proof := upgradeHistoricalProof{upgradePlanEvidence: evidence}
	check := func(step context.Context) error {
		if upgradeReviewExpired(step) || !roots.intact() || !rollbackRootMatches(parent, parent.Name()) || h.checkLiveIdentity(step, roots, proof, plan) != nil {
			return ErrRecoveryRequired
		}
		frozen, e := control.observe(step, false)
		if e != nil || frozen {
			return ErrRecoveryRequired
		}
		current, e := upgradeDestination(step, h.opt, evidence.Installed, b.TargetAgentSHA256, false)
		if e != nil || current != dest || unix.Fstat(source, &st) != nil || interruptedStamp(st) != sourcePin || timer.sample().IsZero() {
			return ErrRecoveryRequired
		}
		return timer.check(step, plan.Authorization.Payload.ExpiresAt, evidence.CertificateExpires)
	}
	planned, err := publishUpgradePlan(ctx, data, before, reviewed, roots.afterPublish, check, (*os.File).Sync)
	if err != nil {
		return fail()
	}
	in.stage, err = pinTerminalStage(data, h.stageDir)
	if err != nil || check(ctx) != nil || unix.Mkdirat(int(parent.Fd()), digest, 0700) != nil {
		return fail()
	}
	pins := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	backups, err := pins.open(parent, digest, true)
	if err != nil {
		return fail()
	}
	retained := false
	defer func() {
		if !retained {
			backups.Close()
		}
	}()
	in.backups = backups
	files := upgradeFormFiles{backups: backups, units: roots.units.pin, config: roots.config.pin, forwarding: evidence.Installed.Forwarding != nil}
	writing := func(step context.Context) error {
		if check(step) != nil || !in.stage.intact() {
			return ErrRecoveryRequired
		}
		current, e := scanUpgradeRecords(data)
		if e != nil || !reflect.DeepEqual(current, planned) {
			return ErrRecoveryRequired
		}
		return nil
	}
	forms, err := publishUpgradeBackups(ctx, files, proof, in.initial, writing, (*os.File).Sync)
	if err != nil || parent.Sync() != nil || writing(ctx) != nil {
		return fail()
	}
	stable := func(step context.Context) error {
		now, e := observeRunningUpgrade(step, evidence.Installed, helper.digest)
		if e != nil || now != live || checkDisabledUpgrade(step) != nil || check(step) != nil {
			return ErrRecoveryRequired
		}
		_, _, e = files.confirm(step, forms)
		return e
	}
	if stable(ctx) != nil {
		return fail()
	}
	at := timer.sample().UTC()
	if at.IsZero() {
		return fail()
	}
	if in.stageClock != nil {
		at, err = in.stageTime(ctx, "plan", at, stable)
		if err != nil {
			return fail()
		}
	}
	if at.Before(in.pins.lastObservationFloor) {
		return fail()
	}
	proof.IntentTime = at
	in.prior = []time.Time{at}
	if !in.validObservations(proof) || !h.rollback.ready(in.pins, proof, plan, upgradegrant.ReadRollbackSelector) {
		return fail()
	}
	advanced, err := recordUpgradeIntent(ctx, in.stage, planned, proof, plan, stable, (*os.File).Sync)
	if err != nil || stable(ctx) != nil {
		return fail()
	}
	current, err := liveAdmissionPrefix(data, before, proof, plan, 1)
	if err != nil || !reflect.DeepEqual(current, advanced) {
		return fail()
	}
	if in.stageClock != nil {
		if _, err := in.recordedTime(ctx, "intent", advanced, stable); err != nil {
			return fail()
		}
	}
	retained = true
	return in, proof, advanced, nil
}
