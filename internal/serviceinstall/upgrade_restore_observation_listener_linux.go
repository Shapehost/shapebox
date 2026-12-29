package serviceinstall

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"sync"
	"time"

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
	// Bind a check that stays live after the callback returns, including
	// when the packet server receives begin.
	available := func(step context.Context) bool {
		_, err := pinObservationListener(step, pinned, enrolled)
		return err == nil
	}
	if ready(ctx, available) != nil || !available(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// The launcher retains the child and its executable until the observer
// returns. Only the stage socket transfers to this call. Supervision and
// exclusion must continue through cleanup and the final child wait.
type installedStagePeer struct {
	forward        *forwardWitness
	intent         upgradeIntentArchive
	lifetime       *installedLifetime
	socket, binary *os.File
	pid            int
}

// The waiting listener has checked its service lease. Recheck retirement
// under the observer lock before transferring the immutable journal.
func (o *stageObserver) handoffForward(ctx context.Context, dst *forwardWitness) error {
	if dst == nil || !o.mu.TryLock() {
		return ErrRecoveryRequired
	}
	defer o.mu.Unlock()
	if !o.retired.Load() || o.failed.Load() || o.complete || o.released || o.journal == nil || len(o.times) != 8 || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	*dst = forwardWitness{o.journal, append([]time.Time(nil), o.times...)}
	return nil
}

func (o *stageObserver) acceptsProposal(raw, node string, now time.Time) bool {
	var plan upgradeJournalPlan
	e := o.evidence
	if !canonicalUpgradeRecord(raw, &plan) || plan.Version != 1 || hash([]byte(raw)) != o.reviewed ||
		node == "" || e.NodeID != node || e.Installed.Config.ResourceEnvelope ||
		e.Installed.Config.ResourcePolicy == nil || e.Generation.ResourceEnvelope != nil {
		return false
	}
	auth, err := json.Marshal(plan.Authorization)
	return err == nil && validateUpgradePlanAuthority(plan.Binding, auth, e, now) == nil
}

// Run only in the independent supervisor. The installer cannot pass begin
// until the supervisor has captured its own source and bound its guards.
// The later ready signal permits dispatch of the restored node.
func serveInstalledObservations(ctx context.Context, peer installedStagePeer, reviewed, plan, observation string, input installedObservationInput, protect func(context.Context, bool) error, listener UpgradeListener, ready func(context.Context) error) (result error) {
	// An aliased descriptor still belongs to the launcher. Do not consume
	// its executable even on a malformed handoff.
	if peer.socket == nil || peer.binary != nil && peer.socket.Fd() == peer.binary.Fd() {
		return ErrRecoveryRequired
	}
	defer func() {
		if peer.socket.Close() != nil || upgradeReviewExpired(ctx) {
			result = ErrRecoveryRequired
		}
	}()
	if _, ok := stageSocketFD(ctx, peer.socket); !ok || peer.pid <= 1 || peer.pid == os.Getpid() || ready == nil || input.stages != nil {
		return ErrRecoveryRequired
	}
	image, err := upgradeLauncherStamp(peer.binary)
	if err != nil {
		return ErrRecoveryRequired
	}
	input.stages, err = newInstalledStageObserver(input.state, reviewed, observation, protect, input.roots, input.catalog.Initial)
	if err != nil || !input.stages.acceptsProposal(plan, input.catalog.NodeID, time.Now()) {
		return ErrRecoveryRequired
	}
	// Do not accept a detached observer or a proposal different from the
	// grant that owns this process. Keep both independent guards in force.
	life := peer.lifetime
	if input.protected == nil || protect == nil || !life.acceptsObservation(ctx, reviewed, plan, observation) {
		return ErrRecoveryRequired
	}
	defer func() {
		if life.intact(ctx) != nil {
			result = ErrRecoveryRequired
		}
	}()
	original := input.protected
	input.protected = func(step context.Context) error {
		return life.guard(step, original)
	}
	input.stages.protected = func(step context.Context, stopped bool) error {
		return life.guard(step, func(c context.Context) error { return protect(c, stopped) })
	}
	installed := input.stages.evidence.Installed
	generation := input.stages.evidence.Generation.SHA256()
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
	// Even Intact updates the handoff's permanent failure bit. Serialize
	// all checks, including the listener callbacks.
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
				return pinned.stages.bindSource(c, source, pinned.trust, guard)
			}
			if listener.withObservationReady(current, pinned.enrolled, announce) != nil || !live(current) {
				pinned.stages.fail()
				return ErrRecoveryRequired
			}
			// Serve synchronously. A failed release reply must not revoke
			// already published evidence by going through the failure above.
			admission := life.scope.admissionTicket(pinned.trust)
			if len(admission) == 0 || life.lease == nil {
				return ErrRecoveryRequired
			}
			retain := func(step context.Context, at time.Time, historical string) error {
				if !peer.intent.provisioned(life.scope, life.lease.root) {
					return ErrRecoveryRequired
				}
				if peer.intent.retain(step, life.scope, hash(admission), at, historical, (*os.File).Sync) != nil ||
					!rollbackRootMatches(peer.intent.dir, peer.intent.dir.Name()) {
					return ErrRecoveryRequired
				}
				return nil
			}
			return pinned.stages.serveStages(current, peer.socket, peer.pid, image, retain)
		})
	}
	o, err := observeAfterCapture(ctx, source, signal, intact, pinned.observe)
	if err == ErrRecoveryRequired && pinned.stages.forwardDone(ctx, pinned.used.Load()) && intact() {
		return pinned.stages.handoffForward(ctx, peer.forward)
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
		return life.guard(step, ready)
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
	if ready == nil || owns == nil || !o.intact(ctx) {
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
		if !o.intact(current) || !owns(current, o.helper.process) || ready(current) != nil || !owns(current, o.helper.process) || !o.intact(current) {
			return ErrRecoveryRequired
		}
		at, err := o.reader.clock()
		if err != nil || at < now || o.record.baseline.remaining(at) == 0 {
			return ErrRecoveryRequired
		}
		return nil
	}) != nil || !o.intact(step) {
		return ErrRecoveryRequired
	}
	read := func(current context.Context) (string, error) {
		if !owns(current, o.helper.process) {
			return "", ErrRecoveryRequired
		}
		units, err := o.sample(current)
		if err != nil || !owns(current, units.process) || !o.intact(current) {
			return "", ErrRecoveryRequired
		}
		return units.node.invocation, nil
	}
	for range 3 {
		if l.ServeObservation(step, o.registration, read) != nil || !o.intact(step) {
			return ErrRecoveryRequired
		}
	}
	return nil
}
