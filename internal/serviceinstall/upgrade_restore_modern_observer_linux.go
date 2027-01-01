package serviceinstall

import (
	"context"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Provision these pins and readers separately from the active writer. The
// operator reader returns an already committed observation without receiving
// any proposed heartbeat values. This observer cannot grant a POST or release.
type modernRestartObserver struct {
	state        restoredObserverState
	liveGuard    func(context.Context) error
	source       modernNodeSource
	registration upgradegrant.RollbackHeartbeatRegistration
	reader       nodeHealthReader
	live         runningReportReview
	helper       stoppedUpgradeUnits
	evidence     upgradeCompletionEvidence
	records      map[string]string
	operator     func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error)
	retain       func(context.Context, rollbackWitnessEvidence) error
}

func (o *modernRestartObserver) intact(ctx context.Context) bool {
	return !upgradeReviewExpired(ctx) && o.liveGuard != nil && o.liveGuard(ctx) == nil &&
		o.state.intact(o.evidence.proof) && !upgradeReviewExpired(ctx)
}

type modernObservation struct {
	modernRestartObserver
	plan                        upgradeJournalPlan
	record                      rollbackWitnessEvidence
	units                       runningUpgradeUnits
	started, reviewed, finished bool
	serving                     bool
}

func (o modernRestartObserver) begin(ctx context.Context) (*modernObservation, error) {
	if o.operator == nil || o.retain == nil {
		return nil, ErrRecoveryRequired
	}
	return o.beginSampling(ctx)
}

func (o modernRestartObserver) beginSampling(ctx context.Context) (*modernObservation, error) {
	e, r := &o.evidence, o.registration
	n := len(e.times)
	var plan upgradeJournalPlan
	if !o.intact(ctx) || o.reader.clock == nil || o.reader.read == nil ||
		o.live.observe == nil || o.live.generation == nil || !e.observed.IsZero() || n != 7 && n != 9 || len(o.records) != n+1 ||
		!canonicalUpgradeRecord(o.records["plan.json"], &plan) || !o.source.matches(e.pins, e.proof, plan) ||
		!r.Valid() || r.Node != e.proof.NodeID || r.Generation != e.generation || r.SourceGeneration != e.proof.Generation.SHA256() ||
		!r.Expires.Equal(e.proof.CertificateExpires) || !time.Now().Before(r.Expires) || time.Now().Before(r.RollbackIntent) ||
		!r.Intent.Equal(e.proof.IntentTime) || !r.Intent.Equal(e.times[0]) || !r.RollbackIntent.Equal(e.times[n-1]) ||
		r.Binding.FromReceiptSHA256 != e.proof.HeadReceiptSHA256 || r.Binding.AuthorizationSHA256 != plan.Binding.AuthorizationSHA256 ||
		r.Binding.PlanSHA256 != hash([]byte(o.records["plan.json"])) || o.records["rollback_intent.json"] == "" ||
		r.RollbackIntentSHA256 != hash([]byte(o.records["rollback_intent.json"])) {
		return nil, ErrRecoveryRequired
	}
	raw, err := json.Marshal(e.proof)
	if err != nil || len(raw) > 128<<10 {
		return nil, ErrRecoveryRequired
	}
	// Retain the original evidence across callbacks, including nested pins.
	var proof upgradeHistoricalProof
	if decode(raw, &proof) != nil {
		return nil, ErrRecoveryRequired
	}
	e.proof = proof
	e.times = slices.Clone(e.times)
	e.pins.retainedAgents = slices.Clone(e.pins.retainedAgents)
	e.pins.nonPublishers = maps.Clone(e.pins.nonPublishers)
	for i := range e.forms.files {
		e.forms.files[i] = maps.Clone(e.forms.files[i])
		e.forms.stamps[i] = maps.Clone(e.forms.stamps[i])
	}
	o.records = maps.Clone(o.records)
	o.reader.clock = restartClock(o.reader.clock)
	b, err := o.reader.capture(ctx, proof.Generation.BootID, r.Binding.PlanSHA256)
	if err != nil || !o.intact(ctx) || !b.matchesRestoredHelper(proof, o.helper, e.generation) {
		return nil, ErrRecoveryRequired
	}
	record := rollbackWitnessEvidence{baseline: b, historical: string(raw), generation: e.generation}
	return &modernObservation{modernRestartObserver: o, plan: plan, record: record}, nil
}

func (o *modernObservation) matchesAttempt(r *restoredSwap, in upgradeCompletionInput, dir string) bool {
	if o == nil || r == nil || r.journal == nil {
		return false
	}
	e := o.evidence
	n := len(in.prior)
	return (n == 6 || n == 8) && len(e.times) == n+1 && e.times[n].Equal(r.intentAt) &&
		slices.EqualFunc(e.times[:n], in.prior, time.Time.Equal) && e.initial == in.initial && e.target == in.target &&
		reflect.DeepEqual(e.forms, r.forms) && maps.Equal(o.records, r.journal.records[dir])
}

func (o *modernObservation) beforeStart(ctx context.Context, from uint64) bool {
	if o == nil || o.started || !o.intact(ctx) {
		return false
	}
	o.started = true
	now, err := o.reader.clock()
	if err != nil || now < from || from < o.record.baseline.from || o.record.baseline.remaining(now) == 0 ||
		!time.Now().Before(o.registration.Expires) || !o.intact(ctx) {
		return false
	}
	o.record.dispatch = now
	return true
}

// Use the observer's own process and generation readers. A later journal
// review must see the same units as any earlier confirmation samples.
func (o *modernObservation) compareRestored(ctx context.Context, inspect func(runningUpgradeUnits) error) (string, error) {
	proof, helper := o.evidence.proof, o.helper
	accept := func(g hostruntime.GenerationObservation) bool {
		want := proof.Generation
		if g.SHA256 != o.record.generation || g.Generation.CgroupInode == want.CgroupInode || !g.Generation.ValidQualificationGeneration() {
			return false
		}
		want.CgroupInode = g.Generation.CgroupInode
		return reflect.DeepEqual(want, g.Generation)
	}

	if !o.intact(ctx) {
		return "", ErrRecoveryRequired
	}
	digest, err := o.live.compareProcesses(ctx, proof.Installed, helper.bootID, helper.process.executable, accept, func(u runningUpgradeUnits) error {
		if u.node.started < o.record.dispatch || u.helper != helper.helper || u.forwarding != helper.forwarding ||
			u.process != helper.process || u.nodeProcess.start <= helper.process.start || o.units.node.MainPID != 0 && o.units != u {
			return ErrRecoveryRequired
		}
		return inspect(u)
	})
	if err != nil || !o.intact(ctx) {
		return "", ErrRecoveryRequired
	}
	return digest, nil
}

// Sample without reading the committed confirmation. The operator may
// still be waiting for the restored node's first heartbeat.
func (o *modernObservation) sample(ctx context.Context) (runningUpgradeUnits, error) {
	var zero, units runningUpgradeUnits
	if o == nil || !o.started || o.reviewed || o.record.dispatch == 0 || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	now, err := o.reader.clock()
	if err != nil || now < o.record.dispatch || o.record.baseline.remaining(now) == 0 {
		return zero, ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, o.record.baseline.remaining(now))
	defer cancel()
	step, stop := context.WithDeadline(step, o.registration.Expires)
	defer stop()
	digest, err := o.compareRestored(step, func(u runningUpgradeUnits) error { units = u; return nil })
	end, clockErr := o.reader.clock()
	if err != nil || digest != o.registration.Generation || clockErr != nil || end < now || o.record.baseline.remaining(end) == 0 || !o.intact(step) {
		return zero, ErrRecoveryRequired
	}
	o.units = units
	return units, nil
}

// Read the operator confirmation inside the process observations. The journal
// contributes restart evidence only and cannot stand in for the confirmation.
func (o *modernObservation) review(ctx context.Context) error {
	if o == nil || o.serving || o.operator == nil || o.retain == nil || o.reviewed || o.record.dispatch == 0 || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	o.reviewed = true
	step, cancel := context.WithDeadline(ctx, o.registration.Expires)
	defer cancel()
	proof, capture := o.evidence.proof, o.record
	var units runningUpgradeUnits
	check := func(current context.Context, b nodeHealthBaseline, w nodeJournalWindow) (uint64, error) {
		return o.reader.checkWindow(current, b, w, func(checked nodeJournalWindow, raw []byte) error {
			ordered, err := checked.verifiedModernJournal(raw)
			if err != nil {
				return ErrRecoveryRequired
			}
			capture.window, capture.journal = checked, ordered
			return nil
		})
	}
	got, err := capture.baseline.reviewWindow(step, proof, o.plan, o.reader, check, func(current context.Context, inspect func(runningUpgradeUnits) error) (string, error) {
		return o.compareRestored(current, func(u runningUpgradeUnits) error {
			c, err := o.operator(current)
			if err != nil || !o.intact(current) || !c.Matches(o.registration, u.node.invocation) || c.AcceptedAt.After(time.Now()) || upgradeReviewExpired(current) {
				return ErrRecoveryRequired
			}
			units, capture.confirmation = u, canonicalRollbackConfirmation(c)
			return inspect(u)
		})
	})
	if err != nil || got != capture.generation || !o.intact(step) {
		return ErrRecoveryRequired
	}
	o.units, o.record = units, capture
	return nil
}

// Project only the shared event times into the wider observer window. The
// writer cannot supply journal bytes, process identities or receipt fields.
func (o *modernObservation) finish(ctx context.Context, at time.Time, writer rollbackWitnessEvidence, units runningUpgradeUnits) error {
	if o == nil || o.finished || !o.reviewed || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	o.finished = true
	got := o.record
	if units != o.units || !got.confirmation.Matches(o.registration, units.node.invocation) || at.After(time.Now()) ||
		got.baseline.from > writer.baseline.from || writer.dispatch < writer.baseline.from ||
		writer.dispatch > got.dispatch || got.dispatch > got.window.started || got.window.until < writer.window.until {
		return ErrRecoveryRequired
	}
	got.baseline.from = writer.baseline.from
	got.window.from = writer.baseline.from
	got.dispatch = writer.dispatch
	got.window.until = writer.window.until
	e := o.evidence
	e.observed = at
	raw, err := e.interruptedReceipt(o.records, true, units.cgroupInode)
	if err != nil {
		return ErrRecoveryRequired
	}
	got.receipt = string(raw)
	if got != writer || !got.validObservation(e.proof.NodeID, e.proof.HeadReceiptSHA256) {
		return ErrRecoveryRequired
	}
	now, err := o.reader.clock()
	if err != nil || o.record.baseline.remaining(now) == 0 || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, o.record.baseline.remaining(now))
	defer cancel()
	step, stop := context.WithDeadline(step, o.registration.Expires)
	defer stop()
	if !o.intact(step) || o.retain(step, got) != nil || !o.intact(step) {
		return ErrRecoveryRequired
	}
	end, err := o.reader.clock()
	if err != nil || o.record.baseline.remaining(end) == 0 || !o.intact(step) {
		return ErrRecoveryRequired
	}
	return nil
}
