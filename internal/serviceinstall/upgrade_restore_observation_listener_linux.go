package serviceinstall

import (
	"context"
	"crypto/sha256"
	"sync"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Check the borrowed socket and copy public trust material before permitting
// shutdown. The supervisor retains the signer and the listener. Neither end
// of the operator connection may use the enrolled node's certificate.
func pinObservationListener(ctx context.Context, l UpgradeListener, enrolled [32]byte) (UpgradeListener, error) {
	if upgradeReviewExpired(ctx) || enrolled == ([32]byte{}) || l.Peer == enrolled {
		return UpgradeListener{}, ErrRecoveryRequired
	}
	cfg, err := l.config(upgradegrant.ObservationALPN)
	if err != nil || sha256.Sum256(cfg.Certificates[0].Certificate[0]) == enrolled || upgradeReviewExpired(ctx) {
		return UpgradeListener{}, ErrRecoveryRequired
	}
	l.Identity, l.Roots = cfg.Certificates[0], cfg.ClientCAs
	return l, nil
}

func (l UpgradeListener) withObservationReady(ctx context.Context, enrolled [32]byte, ready func(context.Context, func(context.Context) bool) error) error {
	if ready == nil {
		return ErrRecoveryRequired
	}
	pinned, err := pinObservationListener(ctx, l, enrolled)
	if err != nil {
		return ErrRecoveryRequired
	}
	// The packet server can receive begin before the callback returns.
	// Keep checking the borrowed listener while the digest is published.
	available := func(step context.Context) bool {
		_, err := pinObservationListener(step, pinned, enrolled)
		return err == nil
	}
	if ready(ctx, available) != nil || !available(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// Run in the independent supervisor before permitting source shutdown.
// sourceReady permits shutdown after the original fleet sample. The later
// ready signal belongs to the restored helper. Cancel the bounded lifetime
// on forward success so waiting for rollback cannot outlive this attempt.
func serveInstalledObservations(ctx context.Context, installed Plan, reviewed, generation string, input installedObservationInput, sourceReady func(context.Context) error, listener UpgradeListener, ready func(context.Context) error) (result error) {
	if ready == nil || sourceReady == nil || upgradeReviewExpired(ctx) || installed.Config.Runtime == nil || ValidatePlan(installed) != nil {
		return ErrRecoveryRequired
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return ErrRecoveryRequired
	}
	pinned, err := input.pin(reviewed)
	if err != nil {
		return ErrRecoveryRequired
	}
	listener, err = pinObservationListener(ctx, listener, pinned.enrolled)
	if err != nil {
		return ErrRecoveryRequired
	}
	lease, err := hostruntime.PinFleetHandoff(installed.Config.Runtime.Capacity)
	if err != nil {
		return ErrRecoveryRequired
	}
	// The packet server and listening goroutine share this pin after
	// readiness. Even Intact updates the handoff's permanent failure bit.
	var mu sync.Mutex
	intact := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return lease.Intact()
	}
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		if lease.Close() != nil || upgradeReviewExpired(ctx) {
			result = ErrRecoveryRequired
		}
	}()
	owns := func(step context.Context, process upgradeHelperProcess) bool {
		mu.Lock()
		defer mu.Unlock()
		return !upgradeReviewExpired(ctx) && process.holdsFleet(step, lease.HeldBy) && !upgradeReviewExpired(ctx)
	}
	live := runningReportReview{observeRunningUpgrade, runningHelperGeneration}
	source, err := captureRestoredFleetSource(ctx, installed, reviewed, generation, live, owns, nodeHealthUsec)
	if err != nil || !intact() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	signal := func(step context.Context) error {
		if !pinned.roots.intact() || !pinned.stages.roots.intact() || !intact() {
			return ErrRecoveryRequired
		}
		return pinned.stages.sourceReady(step, source, func(current context.Context) error {
			live := func(c context.Context) bool {
				mu.Lock()
				defer mu.Unlock()
				return !upgradeReviewExpired(ctx) && !upgradeReviewExpired(c) && pinned.roots.intact() && lease.Intact() && pinned.protected(c) == nil
			}
			announce := func(c context.Context, available func(context.Context) bool) error {
				guard := func(step context.Context) bool {
					return live(step) && available(step)
				}
				if pinned.stages.bindSource(c, source, guard) != nil {
					return ErrRecoveryRequired
				}
				return sourceReady(c)
			}
			if listener.withObservationReady(current, pinned.enrolled, announce) != nil || !live(current) {
				pinned.stages.fail()
				return ErrRecoveryRequired
			}
			return nil
		})
	}
	o, err := observeAfterCapture(ctx, source, signal, intact, pinned.observe)
	if err == ErrRecoveryRequired && pinned.stages.forwardDone(ctx, pinned.used.Load()) && intact() {
		return nil
	}
	if err != nil || o.operator != nil || o.retain != nil || upgradeReviewExpired(ctx) || !intact() {
		return ErrRecoveryRequired
	}
	o.reader = nodeHealthReader{readNodeHealthJournal, nodeHealthUsec}
	o.live = live
	session, err := o.beginSampling(ctx)
	if err != nil {
		return ErrRecoveryRequired
	}
	proof := session.evidence.proof
	if !source.matches(proof, session.registration.Binding.PlanSHA256, session.helper) {
		return ErrRecoveryRequired
	}
	if !owns(ctx, session.helper.process) {
		return ErrRecoveryRequired
	}
	stopped, err := observeStoppedUpgrade(ctx, session.helper.process.digest, proof.Installed)
	if err != nil || !session.helper.sameStoppedStart(stopped, proof.Host.MemoryTotalBytes) ||
		!owns(ctx, stopped.process) || !session.beforeStart(ctx, session.record.baseline.from) {
		return ErrRecoveryRequired
	}
	return session.serveObservations(ctx, listener, func(step context.Context) error {
		current, err := observeStoppedUpgrade(step, session.helper.process.digest, proof.Installed)
		if err != nil || !session.helper.sameStoppedStart(current, proof.Host.MemoryTotalBytes) {
			return ErrRecoveryRequired
		}
		return ready(step)
	}, owns)
}

// Consume a dedicated observer for one operator attempt. Each read is
// independent of the confirmation archive and must see the same processes.
// The three reads surround confirmation and follow durable retention.
func (o *modernObservation) serveObservations(ctx context.Context, l UpgradeListener, ready func(context.Context) error, owns func(context.Context, upgradeHelperProcess) bool) error {
	if o == nil || o.operator != nil || o.retain != nil || o.serving || !o.started || o.reviewed || o.record.dispatch == 0 || o.units != (runningUpgradeUnits{}) {
		return ErrRecoveryRequired
	}
	o.serving = true
	if ready == nil || owns == nil || upgradeReviewExpired(ctx) || !o.state.intact(o.evidence.proof) {
		return ErrRecoveryRequired
	}
	now, err := o.reader.clock()
	if err != nil || now < o.record.dispatch || o.record.baseline.remaining(now) == 0 {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, o.record.baseline.remaining(now))
	defer cancel()
	step, stop := context.WithDeadline(step, o.registration.Expires)
	defer stop()
	l, err = pinObservationListener(step, l, o.registration.Certificate)
	if err != nil {
		return ErrRecoveryRequired
	}
	// Only now can the supervisor allow the installer to dispatch the node.
	if l.ServeObservationReady(step, o.registration, func(current context.Context) error {
		if !o.state.intact(o.evidence.proof) || !owns(current, o.helper.process) || ready(current) != nil || !owns(current, o.helper.process) || !o.state.intact(o.evidence.proof) {
			return ErrRecoveryRequired
		}
		at, err := o.reader.clock()
		if err != nil || at < now || o.record.baseline.remaining(at) == 0 {
			return ErrRecoveryRequired
		}
		return nil
	}) != nil || upgradeReviewExpired(step) {
		return ErrRecoveryRequired
	}
	read := func(current context.Context) (string, error) {
		if !owns(current, o.helper.process) {
			return "", ErrRecoveryRequired
		}
		units, err := o.sample(current)
		if err != nil || !owns(current, units.process) || !o.state.intact(o.evidence.proof) || upgradeReviewExpired(current) {
			return "", ErrRecoveryRequired
		}
		return units.node.invocation, nil
	}
	for range 3 {
		if l.ServeObservation(step, o.registration, read) != nil {
			return ErrRecoveryRequired
		}
	}
	return nil
}
