package serviceinstall

import (
	"context"
	"crypto/sha256"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Run in the independent supervisor before node dispatch. The supervisor
// supplies the reviewed pins, not any observations from the installer.
// It owns the listener and cancels this window on an aborted restart.
func (o modernRestartObserver) serveInstalledObservations(ctx context.Context, listener UpgradeListener, ready func(context.Context) error) error {
	if ready == nil || upgradeReviewExpired(ctx) || o.operator != nil || o.retain != nil {
		return ErrRecoveryRequired
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return ErrRecoveryRequired
	}
	o.reader = nodeHealthReader{readNodeHealthJournal, nodeHealthUsec}
	o.live = runningReportReview{observeRunningUpgrade, runningHelperGeneration}
	session, err := o.beginSampling(ctx)
	if err != nil {
		return ErrRecoveryRequired
	}
	proof := session.evidence.proof
	stopped, err := observeStoppedUpgrade(ctx, session.helper.process.digest, proof.Installed)
	if err != nil || !session.helper.sameStoppedStart(stopped, proof.Host.MemoryTotalBytes) ||
		!session.beforeStart(ctx, session.record.baseline.from) {
		return ErrRecoveryRequired
	}
	return session.serveObservations(ctx, listener, func(step context.Context) error {
		current, err := observeStoppedUpgrade(step, session.helper.process.digest, proof.Installed)
		if err != nil || !session.helper.sameStoppedStart(current, proof.Host.MemoryTotalBytes) {
			return ErrRecoveryRequired
		}
		return ready(step)
	})
}

// Consume a dedicated observer for one operator attempt. Each read is
// independent of the confirmation archive and must see the same processes.
// The three reads surround confirmation and follow durable retention.
func (o *modernObservation) serveObservations(ctx context.Context, l UpgradeListener, ready func(context.Context) error) error {
	if o == nil || o.operator != nil || o.retain != nil || o.serving || !o.started || o.reviewed || o.record.dispatch == 0 || o.units != (runningUpgradeUnits{}) {
		return ErrRecoveryRequired
	}
	o.serving = true
	if ready == nil || upgradeReviewExpired(ctx) || !o.state.intact(o.evidence.proof) {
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
	cfg, err := l.config(upgradegrant.ObservationALPN)
	if err != nil || l.Peer == o.registration.Certificate || sha256.Sum256(cfg.Certificates[0].Certificate[0]) == o.registration.Certificate {
		return ErrRecoveryRequired
	}
	l.Identity, l.Roots = cfg.Certificates[0], cfg.ClientCAs
	// Only now can the supervisor allow the installer to dispatch the node.
	if l.ServeObservationReady(step, o.registration, func(current context.Context) error {
		if !o.state.intact(o.evidence.proof) || ready(current) != nil || !o.state.intact(o.evidence.proof) {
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
		units, err := o.sample(current)
		if err != nil {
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
