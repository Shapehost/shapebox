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
	stages    *stageObserver
	roots     observationRoots
	protected func(context.Context) error
}

type pinnedObservationInput struct {
	installedObservationInput
	trust string
	wait  func(context.Context, string) (observedRollbackStages, error)
	used  atomic.Bool
}

func (in installedObservationInput) cloneTrust() installedObservationInput {
	in.witness.Key = slices.Clone(in.witness.Key)
	in.catalog = in.catalog.clonePins()
	in.rows = slices.Clone(in.rows)
	in.ca = slices.Clone(in.ca)
	return in
}

func (in installedObservationInput) pin(reviewed string) (*pinnedObservationInput, error) {
	if in.state.data == nil || in.state.agent == nil || !stoppedUpgradeRoot(in.root) || in.protected == nil || !in.stages.pending(reviewed) || in.stages.roots == nil || !in.stages.roots.intact() || !in.roots.intact() ||
		in.enrolled == [32]byte{} || len(in.ca) == 0 || len(in.ca) > nodepki.MaxPEMBytes || in.witness.Fetch == nil || len(in.witness.Key) != ed25519.PublicKeySize || in.catalog.Fetch == nil || !in.catalog.boundedPins() || len(in.rows) == 0 || len(in.rows) > 1024 {
		return nil, ErrRecoveryRequired
	}
	in = in.cloneTrust()
	trust := in.trustDigest(in.stages.evidence.Installed.NodeCA.SHA256)
	if trust == "" {
		return nil, ErrRecoveryRequired
	}
	return &pinnedObservationInput{installedObservationInput: in, trust: trust, wait: in.stages.wait}, nil
}

func (in *pinnedObservationInput) capture(ctx context.Context, source restoredFleetSource) (restoredCapture, error) {
	if in == nil || in.wait == nil || upgradeReviewExpired(ctx) || !in.used.CompareAndSwap(false, true) {
		return restoredCapture{}, ErrRecoveryRequired
	}
	events, err := in.wait(ctx, source.reviewed)
	if err != nil || upgradeReviewExpired(ctx) {
		return restoredCapture{}, ErrRecoveryRequired
	}
	return restoredCapture{fleet: source, certificate: in.enrolled, nodeCA: in.ca, stoppedEvidence: stoppedEvidence{observedRollbackStages: events}}, nil
}

func (in *pinnedObservationInput) observe(ctx context.Context, source restoredFleetSource) (modernRestartObserver, error) {
	c, err := in.capture(ctx, source)
	if err != nil {
		return modernRestartObserver{}, ErrRecoveryRequired
	}
	guard := func(step context.Context) error {
		if upgradeReviewExpired(step) || in.stages.failed.Load() || !stoppedUpgradeRoot(in.root) || !in.roots.intact() || in.protected(step) != nil || !stoppedUpgradeRoot(in.root) || !in.roots.intact() || upgradeReviewExpired(step) || in.stages.failed.Load() {
			return ErrRecoveryRequired
		}
		return nil
	}
	// Reopen from this consumer's pins. Only the supervisor's stamps
	// cross the wait. No writer descriptor or proposed registration does.
	installed := in.stages.evidence.Installed
	if !c.files.restored || source.installation != installed.Digest || source.process.digest != installed.Agent.SHA256 ||
		!source.process.pinned() || source.process.executable != c.files.releases.installed[1] ||
		c.helperFrom <= source.captured || guard(ctx) != nil {
		return modernRestartObserver{}, ErrRecoveryRequired
	}
	c.forms, err = in.roots.openForms(in.state.data, source.reviewed, installed.Forwarding != nil)
	if err != nil {
		return modernRestartObserver{}, ErrRecoveryRequired
	}
	defer c.forms.backups.Close()
	verify := func(full bool) bool {
		if guard(ctx) != nil {
			return false
		}
		release, e := in.roots.scanRelease(ctx, source.process.digest, source.reviewed, c.journal, full)
		if e != nil {
			return false
		}
		forms, e := c.forms.scan(ctx)
		return e == nil && c.files.accept("capture", forms, release) && guard(ctx) == nil
	}
	if !verify(true) {
		return modernRestartObserver{}, ErrRecoveryRequired
	}
	c.target = c.files.releases.target[1]
	health := func(prefix restoredPrefix) helperHealthReview {
		var identity stoppedResourceIdentity
		return helperHealthReview{clock: nodeHealthUsec, observe: observeStoppedUpgrade, cgroup: runningUpgradeCgroup, generation: runningHelperGeneration,
			stack: stoppedStackReview{probe: stoppedHelperStack, continuity: restoredResourceContinuity(in.root, prefix.settled, prefix.tail, source.process, &identity)}}
	}
	observer, err := in.state.prepareObserver(ctx, c, in.witness, in.catalog, in.prior, in.rows, health, guard)
	if err != nil || !verify(false) {
		return modernRestartObserver{}, ErrRecoveryRequired
	}
	// Keep the independent roots and supervision live after the stopped
	// capture. The agent lock and original sequence can change on restart.
	observer.liveGuard = guard
	return observer, nil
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
