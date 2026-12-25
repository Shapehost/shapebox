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
	// All samples, including the final authority check, share one clock.
	clock := w.reader.clock
	var last uint64
	w.reader.clock = func() (uint64, error) {
		now, err := clock()
		if err != nil || now < last {
			return 0, ErrRecoveryRequired
		}
		last = now
		return now, nil
	}
	b, err := w.reader.capture(ctx, proof.Generation.BootID, dir[5:])
	if err != nil || !b.matchesRestoredHelper(proof, helper, generation) {
		return "", ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, time.Duration(nodeHealthLimit)*time.Microsecond)
	defer cancel()
	current, err := w.stopped(step, helper.process.digest, proof.Installed)
	if err != nil || !helper.sameStoppedStart(current, proof.Host.MemoryTotalBytes) || !protected(step, true) {
		return "", ErrRecoveryRequired
	}
	from, err := w.reader.clock()
	if err != nil || b.remaining(from) == 0 || upgradeReviewExpired(step) {
		return "", ErrRecoveryRequired
	}
	var observed runningUpgradeUnits
	observe := w.live.observe
	w.live.observe = func(current context.Context, p Plan, digest string) (runningUpgradeUnits, error) {
		units, e := observe(current, p, digest)
		if e != nil || units.node.started < from {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		observed = units
		return units, nil
	}
	dispatch, done := context.WithTimeout(step, b.remaining(from))
	defer done()
	if w.start(dispatch) != nil || !protected(dispatch, false) || w.await(dispatch) != nil || !protected(dispatch, false) {
		return "", ErrRecoveryRequired
	}
	capture := rollbackWitnessEvidence{baseline: b, dispatch: from, historical: string(historical), generation: generation}
	got, err := b.reviewLegacy(dispatch, w.source, in.pins, in.initial, proof, plan, helper, generation, w.reader, w.live, &capture)
	if err != nil || got != generation || !protected(dispatch, false) {
		return "", ErrRecoveryRequired
	}
	health := &restoredHealth{units: observed, generation: got, verifiedAt: w.verifiedAt(), stage: in.stage, agent: original, source: w.source}
	health.raw, err = r.rollbackBytes(in, proof, health)
	if err != nil || !protected(dispatch, false) {
		return "", ErrRecoveryRequired
	}
	end, err := w.reader.clock()
	if err != nil || end < from || b.remaining(end) == 0 || upgradeReviewExpired(dispatch) {
		return "", ErrRecoveryRequired
	}
	capture.receipt = string(health.raw)
	health.evidence = capture
	r.verified = health
	return got, nil
}
