package serviceinstall

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"time"
)

// Provision these inputs independently of the active writer. The observer
// reads the original journal and samples the live services itself. Retaining
// an observation cannot authorize a receipt or a second dispatch.
type legacyRestartObserver struct {
	source   legacyNodeSource
	reader   nodeHealthReader
	live     runningReportReview
	helper   stoppedUpgradeUnits
	evidence upgradeCompletionEvidence
	records  map[string]string
	retain   func(context.Context, rollbackWitnessEvidence) error
}

type legacyObservation struct {
	legacyRestartObserver
	plan   upgradeJournalPlan
	record rollbackWitnessEvidence
	units  runningUpgradeUnits
}

func (o legacyRestartObserver) begin(ctx context.Context) (*legacyObservation, error) {
	e := &o.evidence
	var plan upgradeJournalPlan
	if upgradeReviewExpired(ctx) || o.retain == nil || o.live.observe == nil || o.live.generation == nil || o.reader.clock == nil ||
		!e.observed.IsZero() || len(o.records) > 10 || len(e.times) > 9 || !canonicalUpgradeRecord(o.records["plan.json"], &plan) ||
		!o.source.matches(e.pins, e.initial, e.proof, plan) {
		return nil, ErrRecoveryRequired
	}
	raw, err := json.Marshal(e.proof)
	if err != nil || len(raw) > 128<<10 {
		return nil, ErrRecoveryRequired
	}
	// Own the record and mutable slices before any observer callback.
	var proof upgradeHistoricalProof
	if decode(raw, &proof) != nil {
		return nil, ErrRecoveryRequired
	}
	e.proof = proof
	e.times = slices.Clone(e.times)
	e.pins.retainedAgents = slices.Clone(e.pins.retainedAgents)
	for i := range e.forms.files {
		e.forms.files[i] = maps.Clone(e.forms.files[i])
		e.forms.stamps[i] = maps.Clone(e.forms.stamps[i])
	}
	o.records = maps.Clone(o.records)
	o.reader.clock = restartClock(o.reader.clock)
	b, err := o.reader.capture(ctx, proof.Generation.BootID, hash([]byte(o.records["plan.json"])))
	if err != nil || !b.matchesRestoredHelper(proof, o.helper, e.generation) {
		return nil, ErrRecoveryRequired
	}
	return &legacyObservation{legacyRestartObserver: o, plan: plan, record: rollbackWitnessEvidence{baseline: b, historical: string(raw), generation: e.generation}}, nil
}

func (o *legacyObservation) matchesAttempt(r *restoredSwap, in upgradeCompletionInput, dir string) bool {
	e := o.evidence
	n := len(in.prior)
	return (n == 6 || n == 8) && len(e.times) == n+1 && e.times[n].Equal(r.intentAt) &&
		slices.EqualFunc(e.times[:n], in.prior, time.Time.Equal) && e.initial == in.initial && e.target == in.target &&
		reflect.DeepEqual(e.forms, r.forms) && maps.Equal(o.records, r.journal.records[dir])
}

func (o *legacyObservation) beforeStart(ctx context.Context, from uint64) bool {
	now, err := o.reader.clock()
	if err != nil || now < from || o.record.baseline.remaining(now) == 0 || upgradeReviewExpired(ctx) {
		return false
	}
	o.record.dispatch = now
	return true
}

func (o *legacyObservation) review(ctx context.Context) error {
	e := o.evidence
	live := o.live
	live.observe = func(step context.Context, p Plan, digest string) (runningUpgradeUnits, error) {
		units, err := o.live.observe(step, p, digest)
		if err != nil || units.node.started < o.record.dispatch {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		o.units = units
		return units, nil
	}
	got, err := o.record.baseline.reviewLegacy(ctx, o.source, e.pins, e.initial, e.proof, o.plan, o.helper, e.generation, o.reader, live, &o.record)
	if err != nil || got != e.generation {
		return ErrRecoveryRequired
	}
	return nil
}

// The observer's window must enclose the writer's. Only the common event
// times are projected onto the retained record. All journal bytes, process
// identities and receipt fields must agree after independent reconstruction.
func (o *legacyObservation) finish(ctx context.Context, at time.Time, writer rollbackWitnessEvidence, units runningUpgradeUnits) error {
	got := o.record
	if units != o.units || got.baseline.from > writer.baseline.from || writer.dispatch < writer.baseline.from ||
		writer.dispatch > got.dispatch || got.dispatch > got.window.started || got.window.until < writer.window.until ||
		upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	got.baseline.from = writer.baseline.from
	got.window.from = writer.baseline.from
	got.dispatch = writer.dispatch
	got.window.until = writer.window.until
	e := o.evidence
	e.observed = at
	raw, err := e.interruptedReceipt(o.records, true, o.units.cgroupInode)
	if err != nil {
		return ErrRecoveryRequired
	}
	got.receipt = string(raw)
	if upgradeReviewExpired(ctx) || got != writer || got.window.verifyLegacy([]byte(got.journal)) != nil || o.retain(ctx, got) != nil {
		return ErrRecoveryRequired
	}
	end, err := o.reader.clock()
	if err != nil || o.record.baseline.remaining(end) == 0 || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// Each participant checks its own clock for regressions across the restart.
func restartClock(clock func() (uint64, error)) func() (uint64, error) {
	var last uint64
	return func() (uint64, error) {
		now, err := clock()
		if err != nil || now < last {
			return 0, ErrRecoveryRequired
		}
		last = now
		return now, nil
	}
}
