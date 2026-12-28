package serviceinstall

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Only the independently authenticated operator can arm the restart.
// Its observer and durable record reader receive no writer-proposed proof.
type modernRestartReview struct {
	observer modernRestartObserver
	confirm  func(context.Context, string) (upgradegrant.RollbackHeartbeatConfirmation, error)
	load     func(context.Context) (rollbackWitnessEvidence, error)
}
type prepareModernRestart func(context.Context, upgradegrant.RollbackHeartbeatRegistration) (modernRestartReview, error)
type modernPeer interface {
	Authorize(context.Context, int, string) error
	Release(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error
	Close() error
}
type modernListener interface {
	Accept(context.Context) (modernPeer, int, error)
	Close() error
}
type modernRestartDispatch struct {
	hierarchy                         func(context.Context, stoppedUpgradeUnits, *runningUpgradeUnits) error
	source                            modernNodeSource
	agent                             upgradeJournalStamp
	helper                            stoppedUpgradeUnits
	reader                            nodeHealthReader
	live                              runningReportReview
	protected, stopped, unlock, start func(context.Context) error
	identity                          func(context.Context, bool) error
	prepare                           prepareModernRestart
	listen                            func(context.Context, upgradegrant.RollbackHeartbeatRegistration) (modernListener, error)
	publish                           func(upgradegrant.RollbackHeartbeatRegistration) (rollbackSelector, error)
}

// Called exactly once after the stopped writer has derived the registration.
// Retain the selector on any uncertainty. No journal read permits a retry.
func (r *restoredSwap) dispatchModern(ctx context.Context, in upgradeCompletionInput, proof upgradeHistoricalProof, plan upgradeJournalPlan, reg upgradegrant.RollbackHeartbeatRegistration, d modernRestartDispatch) error {
	if r == nil || r.nodeAttempted || r.consumed {
		return ErrRecoveryRequired
	}
	r.nodeAttempted = true
	if upgradeReviewExpired(ctx) || r.journal == nil || len(r.journal.attempts) == 0 || !in.stage.intact() || !reg.Valid() || reg.Sequence == math.MaxInt64 ||
		!d.source.matches(in.pins, proof, plan) || !reg.RollbackIntent.Equal(r.intentAt) || reg.Binding.PlanSHA256 != in.reviewed ||
		d.reader.clock == nil || d.reader.read == nil || d.live.observe == nil || d.live.generation == nil || d.prepare == nil || d.listen == nil || d.publish == nil ||
		(proof.Generation.ResourceEnvelope != nil && d.hierarchy == nil) || d.protected == nil || d.stopped == nil || d.unlock == nil || d.start == nil || d.identity == nil {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	ctx, stop := context.WithDeadline(ctx, reg.Expires)
	defer stop()
	d.reader.clock = restartClock(d.reader.clock)
	dir := r.journal.attempts[len(r.journal.attempts)-1]
	if !in.matchesSettledPlan(proof, dir) || upgradeReviewExpired(ctx) || d.protected(ctx) != nil || d.stopped(ctx) != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	review, err := d.prepare(ctx, reg)
	if err != nil || review.confirm == nil || review.load == nil || review.observer.source != d.source || review.observer.registration != reg || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	witness, err := review.observer.begin(ctx)
	raw, e := json.Marshal(proof)
	if err != nil || e != nil || witness.record.historical != string(raw) || !witness.matchesAttempt(r, in, dir) || !witness.helper.sameStoppedStart(d.helper, proof.Host.MemoryTotalBytes) {
		return ErrRecoveryRequired
	}
	b, err := d.reader.capture(ctx, proof.Generation.BootID, in.reviewed)
	anchor := witness.record.baseline
	remaining := anchor.remaining(b.from)
	anchor.from = b.from
	if err != nil || remaining == 0 || anchor != b || !b.matchesRestoredHelper(proof, d.helper, reg.Generation) || d.protected(ctx) != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	step, done := context.WithTimeout(ctx, remaining)
	defer done()
	listener, err := d.listen(step, reg)
	if err != nil || listener == nil {
		return ErrRecoveryRequired
	}
	defer listener.Close()
	if d.stopped(step) != nil || d.protected(step) != nil || !witness.intact(step) {
		return ErrRecoveryRequired
	}
	selector, err := d.publish(reg)
	if err != nil || selector == nil {
		return ErrRecoveryRequired
	}
	check := func(current context.Context) error {
		if upgradeReviewExpired(current) || !selector.Intact() || selector.Registration() != reg || d.protected(current) != nil || !in.stage.intact() || upgradeReviewExpired(current) {
			return ErrRecoveryRequired
		}
		return nil
	}
	prefix := func(current context.Context) error {
		if check(current) != nil {
			return ErrRecoveryRequired
		}
		_, _, err := checkStartPrefix(in.stage.data, r.journal, proof, plan, len(in.prior), true)
		if err != nil || !witness.intact(current) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if prefix(step) != nil || d.stopped(step) != nil || prefix(step) != nil || upgradeReviewExpired(step) || d.unlock(step) != nil || prefix(step) != nil || d.identity(step, false) != nil {
		return ErrRecoveryRequired
	}
	from, err := d.reader.clock()
	if err != nil || b.remaining(from) == 0 || !witness.beforeStart(step, from) || prefix(step) != nil || d.identity(step, false) != nil || !witness.intact(step) {
		return ErrRecoveryRequired
	}
	// Keep from for witness ordering. Only an invocation that began during
	// the synchronous start job may receive heartbeat authority.
	dispatch, err := d.reader.clock()
	if err != nil || dispatch < witness.record.dispatch || witness.record.baseline.remaining(dispatch) == 0 || upgradeReviewExpired(step) || d.start(step) != nil {
		return ErrRecoveryRequired
	}
	returned, err := d.reader.clock()
	if err != nil || witness.record.baseline.remaining(returned) == 0 || prefix(step) != nil || upgradeReviewExpired(step) {
		return ErrRecoveryRequired
	}
	peer, pid, err := listener.Accept(step)
	if err != nil || peer == nil {
		return ErrRecoveryRequired
	}
	defer peer.Close()
	released := false
	observe := d.live.observe
	d.live.observe = func(current context.Context, installed Plan, digest string) (runningUpgradeUnits, error) {
		units, err := observe(current, installed, digest)
		if err != nil || units.node.started < dispatch || units.node.started > returned || !released && proof.Generation.ResourceEnvelope != nil && d.hierarchy(current, d.helper, &units) != nil {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return units, nil
	}
	var invocation string
	posted := false
	running := func(current context.Context) error {
		if check(current) != nil || d.identity(current, true) != nil || !witness.intact(current) {
			return ErrRecoveryRequired
		}
		return nil
	}
	hold := modernRollbackHold{baseline: b, dispatch: from, helper: d.helper, reader: d.reader, live: d.live,
		protected: func(current context.Context) error {
			if prefix(current) != nil || posted && d.identity(current, true) != nil {
				return ErrRecoveryRequired
			}
			return nil
		},
		authorize: func(current context.Context, pid int, id string) error {
			if d.identity(current, false) != nil || prefix(current) != nil {
				return ErrRecoveryRequired
			}
			invocation = id
			return peer.Authorize(current, pid, id)
		},
		confirm: func(current context.Context, pinned runningUpgradeUnits) (upgradegrant.RollbackHeartbeatConfirmation, error) {
			var zero upgradegrant.RollbackHeartbeatConfirmation
			before, err := witness.sample(current)
			if err != nil || before != pinned || before.node.MainPID != pid || before.node.invocation != invocation || prefix(current) != nil {
				return zero, ErrRecoveryRequired
			}
			c, err := review.confirm(current, before.node.invocation)
			if err != nil || !c.Matches(reg, invocation) {
				return zero, ErrRecoveryRequired
			}
			after, err := witness.sample(current)
			if err != nil || after != before || prefix(current) != nil {
				return zero, ErrRecoveryRequired
			}
			posted = true
			return c, nil
		},
		release: func(ctx context.Context, c upgradegrant.RollbackHeartbeatConfirmation) error {
			if !witness.intact(ctx) {
				return ErrRecoveryRequired
			}
			if err := peer.Release(ctx, c); err != nil {
				return err
			}
			// Qualification may now populate the previously empty workload groups.
			released = true
			return nil
		}}
	units, err := hold.verify(step, proof, plan, reg, pid)
	if err != nil || witness.review(step) != nil || running(step) != nil {
		return ErrRecoveryRequired
	}
	at := time.Now().UTC()
	evidence, err := r.modernHealth(in, proof, plan, d.source, d.agent, &hold, at, reg)
	if err != nil || witness.finish(step, at, evidence, units) != nil || running(step) != nil {
		return ErrRecoveryRequired
	}
	return r.recordModernRollback(step, in, proof, plan, d.live, review.load, running, (*os.File).Sync, d.source, selector)
}
