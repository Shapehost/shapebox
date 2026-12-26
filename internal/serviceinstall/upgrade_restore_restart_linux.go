package serviceinstall

import (
	"context"
	"encoding/json"
	"time"
)

// The active rollback writer supplies a stage 1 observation and holds
// exclusive service ownership throughout. check revalidates the original
// files, releases, identity and external authority. await only waits for
// evidence to arrive. It cannot certify health or dispatch a second start.
type legacyNodeRestart struct {
	observer            *legacyRestartObserver
	source              legacyNodeSource
	verifiedAt          func() time.Time
	reader              nodeHealthReader
	live                runningReportReview
	stopped             func(context.Context, string, Plan) (stoppedUpgradeUnits, error)
	check, start, await func(context.Context) error
}

func (r *restoredSwap) restartLegacy(ctx context.Context, in upgradeCompletionInput, proof upgradeHistoricalProof, plan upgradeJournalPlan, helper stoppedUpgradeUnits, generation string, w legacyNodeRestart) (string, error) {
	if r == nil || r.consumed || r.nodeAttempted {
		return "", ErrRecoveryRequired
	}
	r.nodeAttempted = true
	if upgradeReviewExpired(ctx) || !in.stage.intact() || r.journal == nil || len(r.journal.attempts) == 0 ||
		w.verifiedAt == nil || w.reader.clock == nil || w.check == nil || w.start == nil || w.await == nil || w.stopped == nil || w.live.observe == nil || w.live.generation == nil ||
		!w.source.matches(in.pins, in.initial, proof, plan) || r.intentAt.Before(proof.IntentTime) {
		return "", ErrRecoveryRequired
	}
	historical, err := json.Marshal(proof)
	if err != nil || len(historical) > 128<<10 {
		return "", ErrRecoveryRequired
	}
	data := in.stage.data
	dir := r.journal.attempts[len(r.journal.attempts)-1]
	n := len(r.journal.records[dir]) - 2
	pins := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	state, err := pins.open(data, "service-agent", true)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	defer state.Close()
	original := pins.stamps[state.Name()]
	protected := func(step context.Context, stopped bool) bool {
		if upgradeReviewExpired(step) || w.check(step) != nil || r.consumed || !in.stage.intact() {
			return false
		}
		name, _, err := checkStartPrefix(data, r.journal, proof, plan, n, true)
		if err != nil || name != dir {
			return false
		}
		fresh, err := pins.open(data, "service-agent", true)
		if err != nil {
			return false
		}
		defer fresh.Close()
		stamp := pins.stamps[fresh.Name()]
		return stamp.Dev == original.Dev && stamp.Ino == original.Ino && (!stopped || stamp == original) && cleanUpgradeStart(state) && upgradeAgentRecordAbsent(state, upgradeReportMarkerName) && in.stage.intact() && !upgradeReviewExpired(step)
	}
	if !protected(ctx, true) {
		return "", ErrRecoveryRequired
	}
	w.reader.clock = restartClock(w.reader.clock)
	var observation *legacyObservation
	if w.observer != nil {
		observation, err = w.observer.begin(ctx)
		if err != nil || observation.record.historical != string(historical) || observation.record.generation != generation ||
			!observation.matchesAttempt(r, in, dir) || !observation.helper.sameStoppedStart(helper, proof.Host.MemoryTotalBytes) || !protected(ctx, true) {
			return "", ErrRecoveryRequired
		}
	}
	b, err := w.reader.capture(ctx, proof.Generation.BootID, dir[5:])
	if err != nil || !b.matchesRestoredHelper(proof, helper, generation) {
		return "", ErrRecoveryRequired
	}
	earliest := b
	if observation != nil {
		earliest = observation.record.baseline
		anchor := earliest
		anchor.from = b.from
		if anchor != b {
			return "", ErrRecoveryRequired
		}
	}
	budget := earliest.remaining(b.from)
	if budget == 0 {
		return "", ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	current, err := w.stopped(step, helper.process.digest, proof.Installed)
	if err != nil || !helper.sameStoppedStart(current, proof.Host.MemoryTotalBytes) || !protected(step, true) {
		return "", ErrRecoveryRequired
	}
	from, err := w.reader.clock()
	if err != nil || earliest.remaining(from) == 0 || upgradeReviewExpired(step) {
		return "", ErrRecoveryRequired
	}
	dispatch, done := context.WithTimeout(step, earliest.remaining(from))
	defer done()
	if observation != nil && (!observation.beforeStart(dispatch, from) || !protected(dispatch, true)) {
		return "", ErrRecoveryRequired
	}
	// Preserve from for witness ordering. The synchronous job must cover
	// the invocation start even when the heartbeat arrives during await.
	sent, err := w.reader.clock()
	if err != nil || earliest.remaining(sent) == 0 || (observation != nil && sent < observation.record.dispatch) ||
		upgradeReviewExpired(dispatch) || w.start(dispatch) != nil {
		return "", ErrRecoveryRequired
	}
	returned, err := w.reader.clock()
	if err != nil || earliest.remaining(returned) == 0 || !protected(dispatch, false) || w.await(dispatch) != nil || !protected(dispatch, false) {
		return "", ErrRecoveryRequired
	}
	var observed runningUpgradeUnits
	observe := w.live.observe
	w.live.observe = func(current context.Context, p Plan, digest string) (runningUpgradeUnits, error) {
		units, e := observe(current, p, digest)
		if e != nil || units.node.started < sent || units.node.started > returned {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		observed = units
		return units, nil
	}
	capture := rollbackWitnessEvidence{baseline: b, dispatch: from, historical: string(historical), generation: generation}
	got, err := b.reviewLegacy(dispatch, w.source, in.pins, in.initial, proof, plan, helper, generation, w.reader, w.live, &capture)
	if err != nil || got != generation || !protected(dispatch, false) {
		return "", ErrRecoveryRequired
	}
	if observation != nil && (observation.review(dispatch) != nil || !protected(dispatch, false)) {
		return "", ErrRecoveryRequired
	}
	health := &restoredHealth{units: observed, generation: got, verifiedAt: w.verifiedAt(), stage: in.stage, agent: original, source: w.source}
	health.raw, err = r.rollbackBytes(in, proof, health)
	if err != nil || !protected(dispatch, false) {
		return "", ErrRecoveryRequired
	}
	capture.receipt = string(health.raw)
	if observation != nil && (observation.finish(dispatch, health.verifiedAt, capture, observed) != nil || !protected(dispatch, false)) {
		return "", ErrRecoveryRequired
	}
	end, err := w.reader.clock()
	if err != nil || end < from || earliest.remaining(end) == 0 || upgradeReviewExpired(dispatch) {
		return "", ErrRecoveryRequired
	}
	health.evidence = capture
	r.verified = health
	return got, nil
}
