package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"slices"
	"sync/atomic"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// Each supervisor provisions its own inputs before shutdown. Waiting returns
// only stopped evidence. Neither process accepts a proposed registration.
type installedObservationInput struct {
	state     restoredObserverState
	root      *os.File
	witness   upgradeIssuerWitness
	catalog   upgradeCurrentSource
	prior     upgradeIssuerHead
	rows      []string
	enrolled  [32]byte
	ca        []byte
	wait      func(context.Context) (stoppedEvidence, error)
	protected func(context.Context) error
}

type pinnedObservationInput struct {
	installedObservationInput
	used atomic.Bool
}

func (in installedObservationInput) pin() (*pinnedObservationInput, error) {
	if in.state.data == nil || in.state.agent == nil || !stoppedUpgradeRoot(in.root) || in.protected == nil || in.wait == nil ||
		in.enrolled == [32]byte{} || len(in.ca) == 0 || len(in.ca) > nodepki.MaxPEMBytes || in.witness.Fetch == nil || len(in.witness.Key) != ed25519.PublicKeySize || in.catalog.Fetch == nil || !in.catalog.boundedPins() || len(in.rows) == 0 || len(in.rows) > 1024 {
		return nil, ErrRecoveryRequired
	}
	in.witness.Key = slices.Clone(in.witness.Key)
	in.catalog = in.catalog.clonePins()
	in.rows = slices.Clone(in.rows)
	in.ca = slices.Clone(in.ca)
	return &pinnedObservationInput{installedObservationInput: in}, nil
}

func (in *pinnedObservationInput) capture(ctx context.Context, source restoredFleetSource) (restoredCapture, error) {
	if in == nil || in.wait == nil || upgradeReviewExpired(ctx) || !in.used.CompareAndSwap(false, true) {
		return restoredCapture{}, ErrRecoveryRequired
	}
	events, err := in.wait(ctx)
	if err != nil || upgradeReviewExpired(ctx) {
		return restoredCapture{}, ErrRecoveryRequired
	}
	return restoredCapture{fleet: source, certificate: in.enrolled, nodeCA: in.ca, stoppedEvidence: events}, nil
}

func (in *pinnedObservationInput) observe(ctx context.Context, source restoredFleetSource) (modernRestartObserver, error) {
	c, err := in.capture(ctx, source)
	if err != nil {
		return modernRestartObserver{}, ErrRecoveryRequired
	}
	guard := func(step context.Context) error {
		if !stoppedUpgradeRoot(in.root) || in.protected(step) != nil || !stoppedUpgradeRoot(in.root) {
			return ErrRecoveryRequired
		}
		return nil
	}
	health := func(prefix restoredPrefix) helperHealthReview {
		var identity stoppedResourceIdentity
		return helperHealthReview{clock: nodeHealthUsec, observe: observeStoppedUpgrade, cgroup: runningUpgradeCgroup, generation: runningHelperGeneration,
			stack: stoppedStackReview{probe: stoppedHelperStack, continuity: restoredResourceContinuity(in.root, prefix.settled, prefix.tail, source.process, &identity)}}
	}
	return in.state.prepareObserver(ctx, c, in.witness, in.catalog, in.prior, in.rows, health, guard)
}

func observeAfterCapture(ctx context.Context, source restoredFleetSource, sourceReady func(context.Context) error, intact func() bool, observe func(context.Context, restoredFleetSource) (modernRestartObserver, error)) (modernRestartObserver, error) {
	var zero modernRestartObserver
	if upgradeReviewExpired(ctx) || sourceReady == nil || intact == nil || observe == nil || !intact() || sourceReady(ctx) != nil || upgradeReviewExpired(ctx) || !intact() {
		return zero, ErrRecoveryRequired
	}
	o, err := observe(ctx, source)
	if err != nil || upgradeReviewExpired(ctx) || !intact() {
		return zero, ErrRecoveryRequired
	}
	return o, nil
}
