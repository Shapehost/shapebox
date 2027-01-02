//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

const ins01IntentPath = "/root/ins01vm/launch-intent"

// Only the opt-in forward fixture supplies a recorder. It receives copies
// of the already verified service pins, never a service or release action.
type ins01ForwardRecorder interface {
	source(context.Context, *ins01LaunchDraft) error
	confirmed(runningUpgradeUnits, upgradegrant.HeartbeatRegistration)
	target(context.Context, *ins01LaunchDraft, upgradegrant.Terminal) error
}

// Only an explicitly selected report rehearsal extends the observation
// beyond the joined installer. Ordinary fleet recording stops at target.
type ins01ForwardCompletion interface {
	complete(context.Context, *ins01LaunchSession, upgradegrant.Terminal) string
}

// Only the separately tagged interruption trial withholds an acknowledgement.
// Its verdict is separate from the terminal that an ordinary launch needs.
type ins01InterruptProbe interface {
	guarded(context.Context, *ins01LaunchSession, bool) error
	finish(context.Context, *ins01LaunchSession, <-chan struct{}, upgradegrant.Terminal, error, error, error) string
}

// INS01LaunchInput is for the sealed ci.4 to ci.5 rehearsal. Approval is
// the exact immutable proposal approved outside the guest. The SQL reader,
// owner watch and operator supervisor remain independent of the installer.
type INS01LaunchInput struct {
	waitRollback                     ins01RollbackWait
	recorder                         ins01ForwardRecorder
	interruption                     ins01InterruptProbe
	Pair, Completion, Review, Permit string
	Approval                         []byte
	Enrolled                         INS01VMEnrollment
	Read                             func(context.Context, string, string, string) ([]string, error)
	Protected                        func(context.Context) error
	Lost                             <-chan struct{}
	Open                             func(context.Context, string, string) (INS01OwnerLinks, error)
	Submit                           func(context.Context, machines.UpgradeHeartbeatEvidence) error
	ObserveQualification             ins01QualificationObserver
}

func (in INS01LaunchInput) request(ctx context.Context) (ins01LaunchRequest, error) {
	var zero ins01LaunchRequest
	if ctx == nil || upgradeReviewExpired(ctx) || in.Open == nil || in.Protected == nil || in.Lost == nil || in.Submit == nil || !INS01RollbackPair && in.ObserveQualification == nil || len(in.Approval) > 16384 {
		return zero, ErrRecoveryRequired
	}
	until, ok := ctx.Deadline()
	if !ok || time.Until(until) > 5*time.Minute || time.Until(until) < 2*time.Minute {
		return zero, ErrRecoveryRequired
	}
	select {
	case <-in.Lost:
		return zero, ErrRecoveryRequired
	default:
	}
	approved, err := ins01Decode[ins01LaunchApproval](in.Approval)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	r := ins01LaunchRequest{path: ins01PlanFile, pair: in.Pair, completion: in.Completion, enrolled: in.Enrolled,
		approved: approved, review: in.Review, permit: in.Permit, read: in.Read}
	if !r.authorized() || in.Protected(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	cmd, err := os.ReadFile("/proc/self/cmdline")
	if err != nil || string(cmd) != ins01LeaseControlArgs {
		return zero, ErrRecoveryRequired
	}
	r.installation, err = LoadPlan(r.path)
	if err != nil || r.installation.Agent.SHA256 != ins01CycleAgent || in.Protected(ctx) != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return r, nil
}

// INS01Launch uses only the ordinary installed owner path. A staged plan,
// operator receipt or successfully reaped child alone is insufficient.
func INS01Launch(ctx context.Context, in INS01LaunchInput) (out upgradegrant.Terminal, why string) {
	if in.interruption != nil {
		return out, "launch-request"
	}
	return ins01Launch(ctx, in, nil)
}

// The rollback-only entry point owns a separate result and never returns a
// forward terminal. Both profiles share the authenticated owner preparation.
type ins01RollbackHook func(context.Context, context.Context, context.CancelFunc, *ins01LaunchSession, *os.File,
	UpgradeListener, <-chan struct{}, string, func() error) string

func ins01Launch(ctx context.Context, in INS01LaunchInput, rollback ins01RollbackHook) (out upgradegrant.Terminal, why string) {
	if INS01RollbackPair != (rollback != nil) || in.interruption != nil && (rollback != nil || in.recorder != nil) {
		return out, "launch-request"
	}
	var zero upgradegrant.Terminal
	r, err := in.request(ctx)
	if err != nil {
		return zero, "launch-request"
	}
	dirs, err := openINS01LaunchRoots(ctx, r.installation)
	if err != nil {
		return zero, "launch-directories"
	}
	defer func() {
		if dirs.close() != nil {
			out, why = zero, "launch-close"
		}
	}()
	check := func(step context.Context) error {
		if upgradeReviewExpired(ctx) || upgradeReviewExpired(step) || in.Protected(step) != nil {
			return ErrRecoveryRequired
		}
		select {
		case <-in.Lost:
			return ErrRecoveryRequired
		default:
			return nil
		}
	}
	end, _ := ctx.Deadline()
	forward := end.Add(-upgradeCleanupGrace - time.Second).UTC()
	if cap := time.Now().UTC().Add(4 * time.Minute); forward.After(cap) {
		forward = cap
	}
	d, refusal := r.prepare(ctx, forward, dirs.input(r.installation, check))
	if refusal != "" {
		return zero, refusal
	}
	if d == nil || d.authorities == nil {
		return zero, "launch-draft"
	}
	defer func() {
		// settleRollback consumes the test signing authority on every
		// return. Earlier refusals still have to erase it here.
		d.authorities.mu.Lock()
		consumed := rollback != nil && d.authorities.closed
		d.authorities.mu.Unlock()
		if !consumed && d.authorities.close() != nil && why == "" {
			out, why = zero, "launch-revoke"
		}
	}()
	return d.run(ctx, r, in, rollback)
}

func (d *ins01LaunchDraft) run(ctx context.Context, r ins01LaunchRequest, in INS01LaunchInput, rollback ins01RollbackHook) (out upgradegrant.Terminal, why string) {
	var zero upgradegrant.Terminal
	release := func(f *os.File) {
		if f.Close() != nil && why == "" {
			out, why = zero, "launch-fd"
		}
	}
	owner, err := ins01PrivateDir(ins01OwnerPath)
	if err != nil {
		return zero, "launch-owner"
	}
	defer release(owner)
	pin, err := pinUpgradeOwner(owner)
	if err != nil {
		return zero, "launch-slot"
	}
	intent, err := ins01PrivateDir(ins01IntentPath)
	if err != nil {
		return zero, "launch-intent"
	}
	defer release(intent)
	root, err := ins01PrivateDir(ins01LeaseSocketDir)
	if err != nil {
		return zero, "launch-socket-dir"
	}
	defer release(root)
	image, err := os.Open(ins01LeaseImage)
	if err != nil {
		return zero, "launch-image"
	}
	defer release(image)
	step, stop := context.WithDeadline(ctx, d.scope.forward)
	defer stop()
	relay, socket, err := listenINS01Relay(step, root)
	if err != nil {
		return zero, "launch-listener"
	}
	defer release(socket)
	stamp, err := upgradeLauncherStamp(image)
	if err != nil || stamp != relay.image || d.in.protected(step) != nil {
		return zero, "launch-changed"
	}
	links, err := in.Open(step, d.scope.node, d.reviewed)
	if err != nil || links.Observer.Listener == nil {
		return zero, "launch-open"
	}
	defer func() {
		if links.Observer.Listener.Close() != nil && why == "" {
			out, why = zero, "launch-listener-close"
		}
	}()
	observer, archive, err := links.bind(step, d, owner, intent)
	if err != nil || d.in.protected(step) != nil {
		return zero, "launch-bind"
	}
	// Check both services before the ordinary or rollback owner can
	// consume the one-use reservation. The installer checks again.
	if checkDisabledUpgrade(step) != nil {
		return zero, "launch-startup"
	}
	t := &ins01LaunchTimeline{draft: d, root: owner, pin: pin, archive: archive, trust: d.in.trustDigest(r.installation.NodeCA.SHA256)}
	s := &ins01LaunchSession{timeline: t, relay: relay, issue: links.Issue, first: make(chan struct{}), barrier: &ins01SupervisorBarrier{arrived: make(chan struct{}), measured: make(chan struct{})}}
	if INS01RollbackPair {
		s.barrier.rollback.wait = in.waitRollback
	} else {
		if in.recorder != nil && in.recorder.source(step, d) != nil {
			return zero, "launch-fleet-source"
		}
		s.barrier.start = newINS01StartTurn()
		s.barrier.start.recorder = in.recorder
		s.barrier.qualification = &ins01QualificationTurn{observer: in.ObserveQualification, gate: newINS01StartTurn()}
	}
	t.guard = s.guard
	if trial := in.interruption; trial != nil {
		t.guard = func(step context.Context, stopped bool) error {
			if err := s.guard(step, stopped); err != nil {
				return err
			}
			return trial.guarded(step, s, stopped)
		}
	}
	served, observed := make(chan error, 1), make(chan error, 1)
	go func() {
		err := s.serve(step, socket, r)
		if err != nil {
			s.rejectQualification("qualification-dispatch")
			stop()
		}
		served <- err
	}()
	go func() {
		err := s.observe(step, r, in.Submit)
		if err != nil {
			stop()
		}
		observed <- err
	}()
	if rollback != nil {
		join := func() error {
			serverErr, observerErr := <-served, <-observed
			if s.retire() != nil || serverErr != nil || observerErr != nil {
				return ErrRecoveryRequired
			}
			return nil
		}
		return zero, rollback(ctx, step, stop, s, image, observer, in.Lost, r.approved.Actor, join)
	}
	refuseRestart := func(context.Context) error { return ErrRecoveryRequired }
	terminal, err := launchInstalledUpgrade(ctx, image, owner, pin, in.Lost, d.in.protected, d.reviewed, d.next.Plan, d.next.Observation, d.scope.forward, d.in, t.protect, observer, refuseRestart, archive)
	if err != nil {
		s.rejectQualification("qualification-installer")
		stop()
	}
	serverErr, observerErr := <-served, <-observed
	if in.interruption != nil {
		return zero, in.interruption.finish(ctx, s, in.Lost, terminal, err, serverErr, observerErr)
	}
	retired := s.retire()
	if err != nil {
		return zero, s.refusal()
	}
	if serverErr != nil || observerErr != nil || retired != nil || t.failed.Load() || t.record.Load() == nil || !pin.occupied.Load() || !relay.intact() ||
		!terminal.Valid() || terminal.Plan != d.reviewed || terminal.Outcome != "completed" || d.in.protected(step) != nil || upgradeReviewExpired(step) {
		return zero, "launch-terminal"
	}
	if in.recorder != nil && in.recorder.target(step, d, terminal) != nil {
		return zero, "launch-fleet-target"
	}
	if report, ok := in.recorder.(ins01ForwardCompletion); ok {
		if refusal := report.complete(step, s, terminal); refusal != "" {
			return zero, refusal
		}
	}
	return terminal, ""
}
