//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The occupied recovery owner retains every original descriptor through
// publication. Prepare must independently arm and confirm one restored
// heartbeat using the authenticated operator. No journal entry can do that.
type ins01CrashServices struct {
	Wait     ins01RollbackWait
	progress ins01RollbackProgress
	Prepare  func(context.Context, upgradegrant.RollbackHeartbeatRegistration) (func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error), error)

	Hold         *modernRollbackHold
	Selector     *upgradegrant.RollbackSelector
	Registration upgradegrant.RollbackHeartbeatRegistration
	Units        runningUpgradeUnits
	VerifiedAt   time.Time
	Check        func(context.Context) error
	Why          string
	used         atomic.Bool
}

type ins01CrashStart struct {
	r          *ins01CrashRestore
	fleet      upgradeFleetWindow
	holder     upgradeHelperProcess
	invocation string
	from       uint64
	sent       bool
	released   bool
}

// The owner has just restored the original forms and reloaded the manager.
// On any uncertainty leave the evidence and any published selector in place.
// Never dispatch another job or append a receipt here.
func (s *ins01CrashServices) start(ctx context.Context, r *ins01CrashRestore) error {
	if s == nil || !s.used.CompareAndSwap(false, true) {
		return ErrRecoveryRequired
	}
	s.Why = "crash-services-input"
	if s.Prepare == nil || s.Wait == nil || upgradeReviewExpired(ctx) || r == nil || r.held == nil || r.stable == nil ||
		r.roots == nil || r.roots.data == nil || r.in.stage == nil || r.in.stage.data != r.roots.data ||
		r.restored == nil || r.restored.consumed || r.restored.nodeAttempted || r.restored.verified != nil ||
		r.restored.journal == nil || len(r.restored.journal.attempts) != 1 || len(r.in.prior) != 7 ||
		r.agent == nil || r.agent.lock == nil || !r.agent.intact() || r.refs == nil || r.lease == nil ||
		!r.lease.Intact() || !stoppedUpgradeRoot(r.input.root) || !r.input.roots.intact() || r.stable(ctx) != nil {
		return ErrRecoveryRequired
	}
	p, old := r.proof, r.original
	if !INS01EligiblePair || INS01RollbackPair || p.Compat == nil || p.Compat.Record.HelperStartWritesState ||
		p.Generation.ResourceEnvelope != nil || p.Installed.Config.ResourceEnvelope || p.Installed.Forwarding != nil ||
		!p.Installed.AutomaticQualification || r.in.pins.manifestSHA256 != ins01CycleManifest ||
		p.Installed.Agent.SHA256 != ins01CycleAgent || p.Generation.HelperSHA256 != ins01CycleAgent ||
		r.plan.Binding.TargetAgentSHA256 != ins01LaunchAgent || r.plan.Binding.ManifestSHA256 != ins01LaunchTarget ||
		r.plan.Binding.GenerationSHA256 != p.Generation.SHA256() || !r.source.matches(r.in.pins, p, r.plan) ||
		!r.in.validObservations(p) || !p.CertificateExpires.After(time.Now()) ||
		!old.helper.validInvocation() || !old.node.validInvocation() || old.bootID != p.Generation.BootID ||
		old.cgroupDevice != p.Generation.CgroupDevice || old.cgroupInode != p.Generation.CgroupInode ||
		!old.process.pinned() || !old.nodeProcess.pinned() || old.process.digest != ins01CycleAgent ||
		old.nodeProcess.digest != ins01CycleAgent || old.process.executable != old.nodeProcess.executable ||
		old.process.pid != old.helper.MainPID || old.nodeProcess.pid != old.node.MainPID ||
		!rollbackSelectorClear(upgradegrant.ReadRollbackSelector) {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithDeadline(ctx, p.CertificateExpires)
	defer cancel()
	a := &ins01CrashStart{r: r}
	// The owner claimed this pin only after verifying the stopped groups.
	// Keep it through the gated transfer, then check the exact new holder.
	a.fleet = upgradeFleetWindow{pin: r.lease, held: true, authority: a.authority}
	s.Why = "crash-services-prefix"
	if a.locked(ctx) != nil || a.prefix(ctx) != nil || !a.releases(ctx) {
		return ErrRecoveryRequired
	}
	s.Why = "crash-helper-start"
	health := helperHealthReview{clock: nodeHealthUsec, observe: a.observeHolder, cgroup: runningUpgradeCgroup, generation: ins01ObservedGeneration}
	dispatch := helperDispatch{clock: nodeHealthUsec, observe: a.beforeHelper, boundary: a.boundary, start: a.startHelper,
		prepare: func(step context.Context) error {
			if a.locked(step) != nil || !a.releases(step) {
				return ErrRecoveryRequired
			}
			return a.locked(step)
		}}
	helper, generation, healthy, err := startRestoredHelper(ctx, p, r.plan, old.process, r.stopped.units, dispatch, health, a.locked, a.release)
	if err != nil || !healthy || !a.sent || !a.released || a.fleet.held || helper.process != a.holder || helper.helper.invocation != a.invocation {
		return ErrRecoveryRequired
	}
	s.Why = "crash-helper-generation"
	dev, ino, err := runningUpgradeCgroup()
	if err != nil || dev != p.Generation.CgroupDevice || ino == 0 || ino == p.Generation.CgroupInode {
		return ErrRecoveryRequired
	}
	stopped := func(step context.Context) error {
		return health.recheckStoppedRestore(step, p, helper, dev, ino, a.locked)
	}
	s.Why = "crash-restart-registration"
	reg, err := a.registration(ctx, ino, generation)
	if err != nil || stopped(ctx) != nil {
		return ErrRecoveryRequired
	}
	return s.startNode(ctx, a, helper, reg, stopped)
}

func (a *ins01CrashStart) authority(ctx context.Context) error {
	r := a.r
	if r.held(ctx) != nil || r.refs.check(ctx) != nil || !r.in.stage.intact() || !r.roots.intact() ||
		!r.proof.CertificateExpires.After(time.Now()) || !stoppedUpgradeRoot(r.input.root) ||
		!cleanUpgradeStart(r.agent.identity.state) || !upgradeAgentRecordAbsent(r.agent.identity.state, upgradeReportMarkerName) {
		return ErrRecoveryRequired
	}
	if a.holder != (upgradeHelperProcess{}) && (a.fleet.held || !a.holder.holdsFleet(ctx, r.lease.HeldBy)) {
		return ErrRecoveryRequired
	}
	return nil
}

// While the helper activates, the stopped-group view necessarily changes.
// Keep all other protections, including the original agent lock and journal.
func (a *ins01CrashStart) locked(ctx context.Context) error {
	r := a.r
	if a.fleet.check(ctx) != nil || !r.agent.intact() {
		return ErrRecoveryRequired
	}
	j, err := scanUpgradeRecords(r.roots.data)
	if err != nil || !reflect.DeepEqual(j, r.restored.journal) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

func (a *ins01CrashStart) releases(ctx context.Context) bool {
	r := a.r
	j := r.restored.journal
	releases := interruptedReleases{opt: r.input.roots.opt}
	got, err := releases.scanRecords(ctx, r.original.process.digest, r.in.reviewed, j.records[j.attempts[0]], true)
	return err == nil && got.targetPresent && got.installed[1] == r.original.process.executable && got.target[1] == r.in.target
}

func (a *ins01CrashStart) beforeHelper(ctx context.Context, _ Plan) (rollbackUnits, error) {
	r := a.r
	if a.sent || !a.fleet.held || r.stable(ctx) != nil || a.locked(ctx) != nil {
		return rollbackUnits{}, ErrRecoveryRequired
	}
	now, err := observeStoppedGroups(ctx, r.input.root, r.proof)
	if err != nil || now != r.stopped || upgradeReviewExpired(ctx) {
		return rollbackUnits{}, ErrRecoveryRequired
	}
	return now.units, nil
}

func (a *ins01CrashStart) boundary(ctx context.Context) (uint64, error) {
	if a.from != 0 || a.r.stable(ctx) != nil || a.locked(ctx) != nil {
		return 0, ErrRecoveryRequired
	}
	from, err := nodeHealthUsec()
	if err != nil || from == 0 {
		return 0, ErrRecoveryRequired
	}
	a.from = from
	return from, nil
}

func (a *ins01CrashStart) release(ctx context.Context, from uint64) error {
	if !a.sent || a.released || a.from == 0 || a.from != from || a.fleet.held || a.invocation == "" || a.locked(ctx) != nil {
		return ErrRecoveryRequired
	}
	a.released = true
	return nil
}

func (a *ins01CrashStart) startHelper(ctx context.Context) error {
	r := a.r
	if a.sent || a.from == 0 || !a.fleet.held || r.stable(ctx) != nil || a.locked(ctx) != nil {
		return ErrRecoveryRequired
	}
	a.sent = true
	live := func(step context.Context) bool {
		now, err := nodeHealthUsec()
		return err == nil && now >= a.from && now-a.from < helperBudgetUsec && !upgradeReviewExpired(step) && !a.released && r.agent.intact()
	}
	return a.fleet.start(ctx, live, func(step context.Context, release func(context.Context) error) error {
		gate, err := r.lease.BeginStartGate()
		if err != nil {
			return ErrRecoveryRequired
		}
		if !live(step) || a.locked(step) != nil {
			gate.Abort()
			return ErrRecoveryRequired
		}
		handoff := activationHandoff{
			stamp: r.original.process.executable, release: release,
			observe: func(c context.Context, pid int) (upgradeHelperProcess, activatingHelper, error) {
				return observeActivatingHelper(c, pid, r.original.process.digest, r.proof.Generation.BootID)
			},
			accept: func(c context.Context, proc upgradeHelperProcess, id string) error {
				if a.fleet.held || a.holder != (upgradeHelperProcess{}) || id == "" || id == r.original.helper.invocation ||
					id == r.original.node.invocation || proc.start <= r.original.process.start || !live(c) {
					return ErrRecoveryRequired
				}
				a.holder, a.invocation = proc, id
				return a.locked(c)
			},
		}
		return handoff.dispatch(step, gate, func(c context.Context) error {
			return runUpgradeUnitJob(c, "start", helperUnitName)
		})
	})
}

func (a *ins01CrashStart) observeHolder(ctx context.Context, digest string, p Plan) (stoppedUpgradeUnits, error) {
	now, err := observeStoppedUpgrade(ctx, digest, p)
	if err != nil || a.fleet.held || now.process != a.holder || now.helper.MainPID != a.holder.pid ||
		a.invocation == "" || now.helper.invocation != a.invocation || a.fleet.check(ctx) != nil {
		return stoppedUpgradeUnits{}, ErrRecoveryRequired
	}
	return now, nil
}
