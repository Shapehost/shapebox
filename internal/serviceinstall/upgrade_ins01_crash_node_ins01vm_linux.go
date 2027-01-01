//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"bytes"
	"context"
	"math"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The normal writer can roll back from swap_intent or helper_started.
// This recovery owns exactly the synced swapped prefix plus rollback_intent.
// Verify the original seven stages and the eighth link without changing the
// normal writer's branch conditions or constructing substitute journal data.
func (a *ins01CrashStart) prefix(ctx context.Context) error {
	r := a.r
	if upgradeReviewExpired(ctx) || len(r.in.prior) != 7 || !r.in.stage.intact() ||
		r.restored.intentAt.Location() != time.UTC || r.restored.intentAt.Before(r.in.prior[6]) || r.restored.intentAt.After(time.Now()) {
		return ErrRecoveryRequired
	}
	tail, err := r.tail(ctx)
	if err != nil || len(tail.Records) != 9 || tail.Reviewed != r.in.reviewed || tail.NodeID != r.proof.NodeID ||
		tail.Records["swapped.json"] == "" || tail.Records["rollback_intent.json"] == "" || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

func (a *ins01CrashStart) matchesGeneration(ino uint64, generation string) bool {
	r := a.r
	want, err := expectedUpgradeGeneration(r.plan, r.proof, true, ino)
	return err == nil && want.ValidQualificationGeneration() && want.SHA256() == generation
}

// Like rollbackRegistration, read the identity while the stopped agent
// lock is still held. Bind the new inode to the original signed generation.
func (a *ins01CrashStart) registration(ctx context.Context, ino uint64, generation string) (upgradegrant.RollbackHeartbeatRegistration, error) {
	var zero upgradegrant.RollbackHeartbeatRegistration
	r := a.r
	p, pins, b := r.proof, r.start, r.plan.Binding
	if !a.released || r.restored.consumed || r.restored.nodeAttempted || a.locked(ctx) != nil || a.prefix(ctx) != nil ||
		!r.source.matches(r.in.pins, p, r.plan) || !r.in.validObservations(p) || len(p.Consumed) != 0 ||
		r.issuer.Count != 1 || !validHash(r.issuer.SHA256) || pins.node != p.NodeID || pins.certificate != r.input.enrolled ||
		pins.nodeCAHash != p.Installed.NodeCA.SHA256 || pins.serverCAHash != p.Installed.ServerCA.SHA256 ||
		!pins.expires.Equal(p.CertificateExpires) || pins.pending.Plan != r.in.reviewed || pins.pending.Authorization != b.AuthorizationSHA256 {
		return zero, ErrRecoveryRequired
	}
	if !a.matchesGeneration(ino, generation) {
		return zero, ErrRecoveryRequired
	}
	id, err := lockedReopenIdentity(ctx, r.roots.data, pins, r.agent.lock)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer id.close()
	old := r.agent.identity
	if id.fileStamp != old.fileStamp || id.stateStamp != old.stateStamp || !bytes.Equal(id.raw, old.raw) {
		return zero, ErrRecoveryRequired
	}
	seq, cert, expires, ok := nodeclient.ReviewUpgradeIdentity(id.raw, pins.nodeCA, pins.node, pins.serverURL, pins.serverCAHash)
	if !ok || seq < 0 || seq >= math.MaxInt64-1 || cert != pins.certificate || !expires.Equal(pins.expires) {
		return zero, ErrRecoveryRequired
	}
	j := r.restored.journal
	record := j.records[j.attempts[0]]["rollback_intent.json"]
	reg := upgradegrant.RollbackHeartbeatRegistration{
		Node: p.NodeID, Certificate: cert, Expires: expires.UTC(), Sequence: seq + 1,
		Generation: generation, SourceGeneration: b.GenerationSHA256,
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: p.HeadReceiptSHA256, PlanSHA256: r.in.reviewed, AuthorizationSHA256: b.AuthorizationSHA256},
		IssuerHeadSHA256: r.issuer.SHA256, RollbackIntentSHA256: hash([]byte(record)),
		Intent: p.IntentTime, RollbackIntent: r.restored.intentAt,
	}
	if !reg.Valid() || !time.Now().Before(reg.Expires) || a.locked(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	return reg, nil
}

func (s *ins01CrashServices) startNode(ctx context.Context, a *ins01CrashStart, helper stoppedUpgradeUnits,
	reg upgradegrant.RollbackHeartbeatRegistration, stopped func(context.Context) error) error {
	r := a.r
	if !a.released || r.restored.nodeAttempted || r.restored.consumed || stopped == nil ||
		!reg.Valid() || a.locked(ctx) != nil || !rollbackSelectorClear(upgradegrant.ReadRollbackSelector) {
		return ErrRecoveryRequired
	}
	r.restored.nodeAttempted = true
	ctx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	s.Why = "crash-restart-arm"
	confirm, err := s.Prepare(ctx, reg)
	if err != nil || confirm == nil || stopped(ctx) != nil || a.prefix(ctx) != nil {
		return ErrRecoveryRequired
	}
	s.Why = "crash-restart-baseline"
	reader := nodeHealthReader{readNodeHealthJournal, restartClock(nodeHealthUsec)}
	base, err := reader.capture(ctx, r.proof.Generation.BootID, r.in.reviewed)
	if err != nil || !base.matchesRestoredHelper(r.proof, helper, reg.Generation) {
		return ErrRecoveryRequired
	}
	now, err := reader.clock()
	if err != nil || base.remaining(now) == 0 {
		return ErrRecoveryRequired
	}
	step, done := context.WithTimeout(ctx, base.remaining(now))
	defer done()
	s.Why = "crash-restart-listen"
	listener, err := upgradegrant.ListenRollback(step, reg)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer listener.Close()
	if stopped(step) != nil || a.prefix(step) != nil {
		return ErrRecoveryRequired
	}
	s.Why = "crash-restart-selector"
	selector, err := upgradegrant.PublishRollbackSelector(reg)
	if err != nil || selector == nil {
		return ErrRecoveryRequired
	}
	// The receipt publisher owns the journal append. This guard remains
	// valid through that change and ends at selector retirement.
	check := func(c context.Context) error {
		if !selector.Intact() || selector.Registration() != reg || a.fleet.check(c) != nil ||
			a.fleet.held || a.holder != helper.process || !selector.Intact() {
			return ErrRecoveryRequired
		}
		return nil
	}
	identity := func(c context.Context, posted bool) error {
		return checkRestoredIdentity(c, r.roots.data, r.start, r.agent.identity, reg, posted)
	}
	prefix := func(c context.Context) error {
		if check(c) != nil || a.prefix(c) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	s.Why = "crash-restart-unlock"
	if prefix(step) != nil || stopped(step) != nil || prefix(step) != nil || !r.agent.intact() ||
		r.agent.lock.close() != nil || prefix(step) != nil || identity(step, false) != nil {
		return ErrRecoveryRequired
	}
	s.Why = "crash-node-start"
	from, err := reader.clock()
	if err != nil || base.remaining(from) == 0 || prefix(step) != nil || identity(step, false) != nil {
		return ErrRecoveryRequired
	}
	dispatch, err := reader.clock()
	if err != nil || dispatch < from || base.remaining(dispatch) == 0 || upgradeReviewExpired(step) ||
		runUpgradeUnitJob(step, "start", nodeUnitName) != nil {
		return ErrRecoveryRequired
	}
	returned, err := reader.clock()
	if err != nil || returned < dispatch || base.remaining(returned) == 0 || prefix(step) != nil {
		return ErrRecoveryRequired
	}
	s.Why = "crash-node-peer"
	peer, pid, err := listener.Accept(step)
	if err != nil || peer == nil {
		return ErrRecoveryRequired
	}
	defer peer.Close()
	old := r.original
	live := runningReportReview{generation: ins01ObservedGeneration, observe: func(c context.Context, plan Plan, digest string) (runningUpgradeUnits, error) {
		u, err := observeRunningUpgrade(c, plan, digest)
		if err != nil || u.node.MainPID != pid || !u.node.validInvocation() || u.node.started < dispatch || u.node.started > returned ||
			u.node.invocation == old.node.invocation || u.node.invocation == old.helper.invocation || u.node.invocation == a.invocation ||
			u.nodeProcess.start <= old.nodeProcess.start || u.process != a.holder || u.helper != helper.helper ||
			u.cgroupDevice != r.proof.Generation.CgroupDevice || u.cgroupInode == r.proof.Generation.CgroupInode {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return u, nil
	}}
	// The identity replaces its predecessor during the POST. Check only
	// before authorization and after independent confirmation of that POST.
	var invocation string
	posted := false
	hold := &modernRollbackHold{baseline: base, dispatch: from, helper: helper, reader: reader, live: live,
		protected: func(c context.Context) error {
			if prefix(c) != nil {
				s.Why = "crash-node-prefix"
				return ErrRecoveryRequired
			}
			if posted && identity(c, true) != nil {
				s.Why = "crash-node-identity"
				return ErrRecoveryRequired
			}
			return nil
		},
		authorize: func(c context.Context, peerPID int, id string) error {
			s.Why = "crash-node-authorize"
			if peerPID != pid || invocation != "" || id == "" || identity(c, false) != nil || prefix(c) != nil {
				return ErrRecoveryRequired
			}
			invocation = id
			if peer.Authorize(c, pid, id) != nil {
				return ErrRecoveryRequired
			}
			s.Why = "crash-node-post"
			return s.progress.once(c, false, func() error { return s.Wait(c, reg, false) })
		},
		confirm: func(c context.Context, pinned runningUpgradeUnits) (upgradegrant.RollbackHeartbeatConfirmation, error) {
			s.Why = "crash-node-confirm"
			var zero upgradegrant.RollbackHeartbeatConfirmation
			same := func() bool {
				u, err := live.observe(c, r.proof.Installed, r.original.process.digest)
				return err == nil && u == pinned && u.node.invocation == invocation && prefix(c) == nil
			}
			if posted || !same() {
				return zero, ErrRecoveryRequired
			}
			result, err := confirm(c, invocation)
			if err != nil || !result.Matches(reg, invocation) || !same() || identity(c, true) != nil {
				return zero, ErrRecoveryRequired
			}
			posted = true
			return result, nil
		},
		release: func(c context.Context, result upgradegrant.RollbackHeartbeatConfirmation) error {
			s.Why = "crash-node-release"
			if !posted || !result.Matches(reg, invocation) || prefix(c) != nil || identity(c, true) != nil {
				return ErrRecoveryRequired
			}
			if peer.Release(c, result) != nil {
				return ErrRecoveryRequired
			}
			s.Why = "crash-node-qualification"
			if err := s.progress.once(c, true, func() error { return s.Wait(c, reg, true) }); err != nil {
				return err
			}
			// A successful qualification still needs the final process,
			// generation and journal sample inside the original health window.
			s.Why = "crash-node-resample"
			return nil
		}}
	s.Why = "crash-node-health"
	units, err := hold.verify(step, r.proof, r.plan, reg, pid)
	if err != nil {
		return ErrRecoveryRequired
	}
	s.Why = "crash-node-recheck"
	if !posted || !hold.confirmation.Matches(reg, units.node.invocation) || prefix(step) != nil {
		return ErrRecoveryRequired
	}
	s.Why = "crash-node-final"
	current := func(c context.Context) error {
		if check(c) != nil || identity(c, true) != nil || upgradeReviewExpired(c) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if current(step) != nil {
		return ErrRecoveryRequired
	}
	at := time.Now().UTC()
	if at.Before(hold.confirmation.AcceptedAt) || !at.Before(reg.Expires) || upgradeReviewExpired(step) {
		return ErrRecoveryRequired
	}
	s.Hold, s.Selector, s.Registration = hold, selector, reg
	s.Units, s.VerifiedAt, s.Check, s.Why = units, at, current, ""
	return nil
}
