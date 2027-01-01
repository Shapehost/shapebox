//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"syscall"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// INS01Interrupted describes a stopped, occupied installation. This
// diagnosis conveys no authority to resume a journal or admit work.
type INS01Interrupted struct {
	Plan, Authorization, Generation, LastStage string
	Stage                                      string
	Count                                      int
	Signal                                     int `json:",omitempty"`
}

// The stage observer visits guarded under its mutex. The direct parent
// consumes the result after Wait and after joining both exchanges.
type ins01SwappedTrial struct {
	approved    func(string) bool
	observation INS01Interrupted
	refs        *upgradeUnitRefs
	lease       *hostruntime.FleetHandoff
	before      stoppedGroupSample
	crash       func(context.Context, *ins01LaunchSession) bool
	attempted   bool
	recover     func(context.Context, *ins01SwappedTrial, *ins01LaunchSession, <-chan struct{}) string
}

// INS01InterruptAtSwap is available only in the disposable ci.4 to ci.5
// rehearsal. Require a second approval bound to this installation before
// testing what happens when the launch supervisor refuses the start.
func INS01InterruptAtSwap(ctx context.Context, in INS01LaunchInput, approved func(string) bool) (INS01Interrupted, string) {
	return ins01InterruptAfterSwap(ctx, in, approved, nil, nil)
}

func ins01InterruptAfterSwap(ctx context.Context, in INS01LaunchInput, approved func(string) bool, crash func(context.Context, *ins01LaunchSession) bool, recovery func(context.Context, *ins01SwappedTrial, *ins01LaunchSession, <-chan struct{}) string) (out INS01Interrupted, why string) {
	var zero INS01Interrupted
	if INS01RollbackPair || in.Pair != ins01LaunchPair || in.interruption != nil || in.recorder != nil || approved == nil || (crash == nil) != (recovery == nil) {
		return zero, "interrupt-request"
	}
	trial := &ins01SwappedTrial{approved: approved, crash: crash, recover: recovery}
	defer func() {
		if trial.lease != nil && trial.lease.Close() != nil {
			out, why = zero, "interrupt-fleet-release"
		}
		if trial.refs != nil && trial.refs.release() != nil {
			out, why = zero, "interrupt-unit-release"
		}
	}()
	in.interruption = trial
	terminal, why := ins01Launch(ctx, in, nil)
	if why != "" {
		return zero, why
	}
	if terminal != (upgradegrant.Terminal{}) || !trial.validObservation() {
		return zero, "interrupt-verdict"
	}
	return trial.observation, ""
}

func (trial *ins01SwappedTrial) validObservation() bool {
	if trial == nil || !trial.observation.valid() {
		return false
	}
	if trial.crash == nil {
		return !trial.attempted && trial.observation.Signal == 0
	}
	return trial.attempted && trial.observation.Signal == int(syscall.SIGKILL)
}

func (r INS01Interrupted) valid() bool {
	return (r.Signal == 0 || r.Signal == int(syscall.SIGKILL)) && r.Stage == "swapped" && r.Count == 7 && validHash(r.Plan) && validHash(r.Authorization) && validHash(r.Generation) && validHash(r.LastStage)
}

// A boundary guard at seven stages can only follow the parent's synced
// swap comparison. Never poll for a filename or accept a rollback prefix.
func (trial *ins01SwappedTrial) guarded(ctx context.Context, s *ins01LaunchSession, stopped bool) error {
	if trial == nil || trial.refs != nil || trial.observation != (INS01Interrupted{}) || ctx == nil || upgradeReviewExpired(ctx) || s == nil || s.timeline == nil || s.timeline.draft == nil || trial.approved == nil {
		return ErrRecoveryRequired
	}
	o, _ := ctx.Value(stageGuardKey{}).(*stageObserver)
	if o == nil || o.complete || len(o.times) > 7 {
		return ErrRecoveryRequired
	}
	if len(o.times) < 7 {
		return nil
	}
	t := s.timeline
	h := s.holder.Load()
	d := t.draft
	if !stopped || o != t.stage.Load() || !o.admissionClosed.Load() || o.candidateFrom != 0 || o.helperFrom != 0 || o.released || o.retired.Load() || o.failed.Load() ||
		!o.files.swapped || o.files.restored || !o.files.releases.targetPresent || !trial.approved(d.reviewed) ||
		h == nil || h.stage.Load() != o || h.data.Load() == nil || h.agent.Load() == nil ||
		s.barrier == nil || s.barrier.used.Load() || s.barrier.start == nil || s.barrier.start.requested.Load() || !s.barrier.start.captured.Load() ||
		!s.relay.intact() || !t.holds(ctx) || t.record.Load() == nil || t.record.Load().Plan != d.reviewed {
		return ErrRecoveryRequired
	}
	var p upgradeJournalPlan
	if !canonicalUpgradeRecord(d.next.Plan, &p) || hash([]byte(d.next.Plan)) != d.reviewed || p.Binding.GenerationSHA256 != d.scope.generation || p.Binding.ManifestSHA256 != ins01LaunchTarget || p.Binding.TargetAgentSHA256 != ins01LaunchAgent {
		return ErrRecoveryRequired
	}
	result := INS01Interrupted{Plan: d.reviewed, Authorization: p.Binding.AuthorizationSHA256, Generation: d.scope.generation, LastStage: o.previous, Stage: "swapped", Count: len(o.times)}
	if !result.valid() || s.guard(ctx, true) != nil || !t.holds(ctx) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	// The child releases its own references on the error path. Retain the
	// same stopped units from before that release through the last readback.
	// A new connection after Wait cannot prove the original transitions.
	refs, err := holdUpgradeUnits(ctx, openUpgradeBus)
	if err != nil {
		return ErrRecoveryRequired
	}
	trial.refs = refs
	proof := upgradeHistoricalProof{upgradePlanEvidence: o.evidence, IntentTime: o.times[0]}
	trial.before, err = observeStoppedGroups(ctx, d.in.root, proof)
	if err != nil || !trial.sameStop(ctx, trial.before) || s.guard(ctx, true) != nil || !t.holds(ctx) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	// Never authorize a candidate start. The ordinary refusal has no
	// signal. Only the distinct crash build can supply an exit witness.
	if trial.crash != nil {
		if trial.attempted || !trial.approved(d.reviewed) || trial.refs.check(ctx) != nil {
			return ErrRecoveryRequired
		}
		// Pin the named fleet lock while the installer still holds it.
		// Only the interrupted owner can reclaim it after exit.
		trial.lease, err = hostruntime.PinFleetHandoff(o.evidence.Installed.Config.Runtime.Capacity)
		if err != nil || !trial.lease.Intact() || !trial.lease.HeldBy(ctx, h.pid) || !trial.approved(d.reviewed) {
			return ErrRecoveryRequired
		}
		trial.attempted = true
		if !trial.crash(ctx, s) || !trial.lease.Intact() {
			return ErrRecoveryRequired
		}
		result.Signal = int(syscall.SIGKILL)
	}
	trial.observation = result
	return ErrRecoveryRequired
}

func (trial *ins01SwappedTrial) sameStop(ctx context.Context, sample stoppedGroupSample) bool {
	return trial != nil && sample == trial.before && sample.units.nodeChanged != 0 && sample.units.helperChanged != 0 &&
		sample.groups[0] != 0 && sample.groups[1] != 0 && trial.refs.check(ctx) == nil
}

func (trial *ins01SwappedTrial) finish(ctx context.Context, s *ins01LaunchSession, lost <-chan struct{}, terminal upgradegrant.Terminal, installErr, serverErr, observerErr error) string {
	if s == nil || s.closeProcess() != nil {
		return "interrupt-exit"
	}
	if trial != nil && trial.attempted && !trial.validObservation() {
		return "interrupt-exit-unproven"
	}
	if !trial.validObservation() {
		// Both goroutines have joined, so the existing diagnostic is stable.
		// Keep the refusal while identifying an earlier installer failure.
		return s.refusal()
	}
	if installErr != ErrRecoveryRequired || serverErr == nil || observerErr == nil || terminal != (upgradegrant.Terminal{}) ||
		ctx == nil || upgradeReviewExpired(ctx) || lost == nil || !s.relay.intact() ||
		s.timeline == nil || s.timeline.stage.Load() == nil || s.timeline.stage.Load().previous != trial.observation.LastStage {
		return "interrupt-state"
	}
	if why := trial.readback(ctx, s, lost, terminal); why != "" {
		return why
	}
	if trial.approved == nil || !trial.approved(trial.observation.Plan) || trial.refs.check(ctx) != nil || upgradeReviewExpired(ctx) {
		return "interrupt-approval"
	}
	if trial.crash != nil {
		if trial.recover == nil {
			return "crash-recovery-missing"
		}
		return trial.recover(ctx, trial, s, lost)
	}
	return ""
}
