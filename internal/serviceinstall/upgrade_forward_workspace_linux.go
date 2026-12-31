package serviceinstall

import (
	"context"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
)

// The caller must hold exclusive freezer control continuously and
// recheck that same authority in exclusive, including during cleanup.
// The caller holds DATA and supplies independent directory pins. Neither
// callback may reacquire the unit or configuration locks held here.
// No freezer operation or recovery is authorized by this adapter alone.
func runInstalledForwardFreeze(ctx context.Context, data, dir, units, config *os.File, reviewed string, authenticated *upgradeJournalSnapshot, evidence upgradePlanEvidence, helper upgradeHelperProcess, publish func(context.Context) error, exclusive func(context.Context) error) error {
	return runInstalledForwardFreezeThen(ctx, data, dir, units, config, reviewed, authenticated, evidence, helper, publish, exclusive, nil)
}

// Only a synchronous continuation can borrow the original service locks
// and freezer descriptors. A returned snapshot cannot authorize reentry.
func runInstalledForwardFreezeThen(ctx context.Context, data, dir, units, config *os.File, reviewed string, authenticated *upgradeJournalSnapshot, evidence upgradePlanEvidence, helper upgradeHelperProcess, publish func(context.Context) error, exclusive func(context.Context) error, handoff *freezeHandoff) (result error) {
	if handoff != nil {
		// The stopped stack cannot release a running node. The modern
		// rollback hold and independent confirmation are still required.
		// Refuse before publishing intent or performing any service operation.
		if !handoff.input.pins.sourceWithoutCompat && handoff.input.stageClock == nil || publish != nil || handoff.lease == nil || handoff.backupRoot == nil || handoff.input.backups != nil || len(handoff.input.prior) != 0 || handoff.source == nil || handoff.target != (upgradeJournalStamp{}) || handoff.stageDir == nil || handoff.opt == nil || handoff.prepare == nil || handoff.terminal.Valid() || evidence.Generation.ResourceEnvelope != nil || evidence.Installed.Config.ResourceEnvelope {
			return ErrRecoveryRequired
		}
	}
	if authenticated == nil || upgradeReviewExpired(ctx) || exclusive == nil || (handoff == nil && publish == nil) || !helper.pinned() {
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
	var agent stoppedAgent
	defer agent.close()
	var admission *stoppedUpgradeUnits
	observe := func(step context.Context) (stoppedUpgradeUnits, error) {
		if !intact() {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		o, err := observeStoppedUpgrade(step, helper.digest, evidence.Installed)
		if err != nil || !intact() || admission != nil && (!agent.intact() || !o.sameStoppedStart(*admission, evidence.Host.MemoryTotalBytes)) {
			return stoppedUpgradeUnits{}, ErrRecoveryRequired
		}
		return o, nil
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
	// A policy-only generation has no embedded control readings. Capture
	// them independently while the original node still runs. Never attach
	// these observations to the signed generation or use them as a grant.
	controls := evidence.Generation.ResourceEnvelope
	if controls == nil {
		cfg := evidence.Installed.Config
		if cfg.ResourceEnvelope || cfg.ResourcePolicy == nil || cfg.Runtime == nil || verify(ctx) != nil {
			return ErrRecoveryRequired
		}
		controls, err = hostruntime.ObserveUpgradeControls(ctx, *cfg.ResourcePolicy, cfg.Runtime.Capacity, cfg.Runtime.QualificationReserve, helper.digest, helper.pid)
		if err != nil || verify(ctx) != nil {
			return ErrRecoveryRequired
		}
	}
	inventory := func(step context.Context, control string) error {
		return inspectFrozenUpgradeLocked(step, root, releases, evidence.Generation, controls, helper, control)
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
	observed, err := bindForwardObservations(root, evidence, controls, runningHelperGeneration, stoppedHelperStack, helper, observe, inventory, stoppedHelperProbe, installer.Observe, time.Now, w)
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
	var finish finishFreeze
	var stage *terminalStage
	var advanced *upgradeJournalSnapshot
	var in upgradeCompletionInput
	var proof upgradeHistoricalProof
	var refs *upgradeUnitRefs
	var plan upgradeJournalPlan
	if handoff != nil {
		if !canonicalUpgradeRecord(reviewed, &plan) {
			return ErrRecoveryRequired
		}
		if _, err := pinTerminalStage(data, handoff.stageDir); err != nil {
			return ErrRecoveryRequired
		}
		// Keep the manager's exit records alive across the synchronous
		// handoff and any authorized rollback. Never couple this proof to
		// the independent authority needed to thaw our own freeze.
		refs, err = holdUpgradeUnits(ctx, openUpgradeBus)
		if err != nil {
			return ErrRecoveryRequired
		}
		defer func() {
			if refs.release() != nil {
				result = ErrRecoveryRequired
			}
		}()
		closed := &freezePrefix{}
		observed.closed = closed
		defer func() {
			if in.backups != nil {
				in.backups.Close()
			}
		}()
		publishLocked = func(step context.Context) error {
			timer := upgradeReviewClock{clock: time.Now}
			var intent *upgradeJournalSnapshot
			var e error
			if refs.check(step) != nil {
				return ErrRecoveryRequired
			}
			in, proof, intent, e = handoff.publishIntent(step, services, authenticated, reviewed, evidence, plan, helper, &control, &timer)
			if e != nil || refs.check(step) != nil {
				return ErrRecoveryRequired
			}
			stage = in.stage
			if handoff.stageTarget(step, services, authenticated, proof, plan, helper, &in, &control, &timer, intent) != nil || refs.check(step) != nil {
				return ErrRecoveryRequired
			}
			stopped, e := handoff.closeAdmission(step, services, authenticated, proof, plan, helper, in, &control, &timer, observe, closed, &agent)
			if e != nil || refs.check(step) != nil {
				return ErrRecoveryRequired
			}
			admission = &stopped
			at := time.Now().UTC()
			if in.stageClock != nil {
				at, e = in.stageTime(step, "admission_closed", in.prior[len(in.prior)-1], func(current context.Context) error {
					if !agent.intact() || verify(current) != nil || closed.verify(data) != nil {
						return ErrRecoveryRequired
					}
					_, err := observe(current)
					return err
				})
				if e != nil {
					return ErrRecoveryRequired
				}
			}
			in.prior = append(in.prior, at)
			if !in.validObservations(proof) || refs.check(step) != nil {
				return ErrRecoveryRequired
			}
			return nil
		}
		finish = func(step context.Context, prefix *freezePrefix, stable func(context.Context) error) error {
			var e error
			if !agent.intact() || refs.check(step) != nil {
				return ErrRecoveryRequired
			}
			advanced, e = commitHelperQuiescent(step, prefix, stage, proof, plan, stable, agent.lock.syncAdmission(agent.identity.state, (*os.File).Sync))
			if e != nil || refs.check(step) != nil {
				return ErrRecoveryRequired
			}
			recorded, e := in.recordedTime(step, "helper_quiescent", advanced, func(current context.Context) error {
				if !agent.intact() {
					return ErrRecoveryRequired
				}
				return stable(current)
			})
			if e != nil {
				return ErrRecoveryRequired
			}
			in.prior = append(in.prior, recorded)
			return nil
		}
	}
	err = withForwardWorkspace(ctx, evidence.Installed, configRoot+"/smoke-profile.json", observed, func(bound upgradeFreezeWindow) error {
		return runForwardFreezeThen(ctx, data, dir, reviewed, authenticated, evidence, helper, time.Now, publishLocked, bound, finish)
	})
	if !intact() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	if err != nil || handoff == nil {
		return err
	}
	// The workspace final check must precede qualification, which can
	// legitimately change workspace files. The helper is still thawed here.
	if advanced == nil || !agent.intact() || !stage.intact() || !control.used || !control.confirmed || control.armed {
		return ErrRecoveryRequired
	}
	if frozen, e := control.observe(ctx, false); e != nil || frozen || !intact() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	if !in.valid(proof) || refs.check(ctx) != nil {
		return ErrRecoveryRequired
	}
	guard := func(step context.Context) error {
		if refs.check(step) != nil {
			return ErrRecoveryRequired
		}
		return exclusive(step)
	}
	terminal, err := runInstalledUpgradeStart(ctx, services, proof, plan, handoff.target, helper, pin, handoff.opt, handoff.nodeConfig, handoff.nodeCA, handoff.certificate, advanced, handoff.lease, guard, handoff.prepare, handoff.rollback, in, &agent)
	if err != nil || refs.check(ctx) != nil {
		return ErrRecoveryRequired
	}
	handoff.terminal = terminal
	return nil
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
