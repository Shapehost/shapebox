//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"slices"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The rollback channel carries a one-use rendezvous, never a registration,
// confirmation, generation or receipt supplied by the other participant.
const ins01ConfirmRollbackMeasurement = "verified-rollback-measurement-v1"

type ins01RollbackMeasurement struct {
	progress     ins01RollbackProgress
	wait         ins01RollbackWait
	comparison   atomic.Pointer[ins01Comparison]
	source       atomic.Pointer[string]
	registration atomic.Pointer[upgradegrant.RollbackHeartbeatRegistration]
	selector     atomic.Pointer[upgradegrant.RollbackSelector]
	readback     atomic.Pointer[ins01RollbackReadback]
	restored     atomic.Pointer[runningUpgradeUnits]
	ready        atomic.Bool
	matched      atomic.Bool
}

// This local pin is only a comparison input for independent settlement.
// It is neither a forward terminal nor authority to release the owner.
type ins01RollbackReadback struct {
	registration upgradegrant.RollbackHeartbeatRegistration
	digest       string
	stamp        upgradeJournalStamp
}

// The authenticated begin guard holds the stage mutex. Only the original
// protect callback publishes s.first and both stage pointers. Wait after
// it returns. The independent capture below needs none of the mutex,
// the admission_closed record, or any reply from the installer.
func (m *ins01RollbackMeasurement) waitSource(ctx context.Context, expected string, live func(context.Context) error) error {
	if ctx == nil || live == nil || !validHash(expected) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	if _, ok := ctx.Deadline(); !ok {
		return ErrRecoveryRequired
	}
	for {
		if live(ctx) != nil || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		if source := m.source.Load(); source != nil {
			if *source != expected || live(ctx) != nil || upgradeReviewExpired(ctx) {
				return ErrRecoveryRequired
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ErrRecoveryRequired
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func (s *ins01LaunchSession) rollbackProtect(ctx context.Context, stopped bool) error {
	if !INS01RollbackPair || s == nil || s.barrier == nil || s.timeline == nil || s.timeline.protect(ctx, stopped) != nil {
		return s.fail()
	}
	o := s.timeline.stage.Load()
	if o == nil || o.readySource.Load() == nil || o.retired.Load() || o.failed.Load() {
		return s.fail()
	}
	m := &s.barrier.rollback
	if stopped && m.source.Load() == nil || m.waitSource(ctx, o.readySource.Load().digest, s.observing) != nil {
		return s.fail()
	}
	return nil
}

// Signal only after a fresh running-service probe, independently matching
// both invocations, executable and generation to the supervisor's own pins.
func (s *ins01LaunchSession) rollbackCaptured(ctx context.Context, source restoredFleetSource) error {
	if !INS01RollbackPair || s == nil || s.barrier == nil || s.observing(ctx) != nil {
		return s.fail()
	}
	t := s.timeline
	o := t.stage.Load()
	digest := source.boundDigest(t.draft.next.Observation, t.trust)
	if !o.pending(t.draft.reviewed) || !validHash(digest) || o.readySource.Load() == nil ||
		o.readySource.Load().digest != digest || s.observing(ctx) != nil ||
		!s.barrier.rollback.source.CompareAndSwap(nil, &digest) {
		return s.fail()
	}
	return nil
}

// A swap-only rollback has a valid product receipt but never started the
// candidate. Demand the exact timeline published by the local stage observer.
func ins01RollbackMatches(r upgradegrant.RollbackReceipt, reg upgradegrant.RollbackHeartbeatRegistration, times []time.Time, source, target string, now time.Time) bool {
	return r.Valid() && reg.Valid() && len(r.Stages) == 9 && r.Stages[7] == "helper_started" &&
		len(times) == 9 && slices.Equal(r.Evidence.StageTimes, times) &&
		times[0].Equal(reg.Intent) && times[8].Equal(reg.RollbackIntent) &&
		r.Binding == reg.Binding && r.LastStageSHA256 == reg.RollbackIntentSHA256 &&
		r.Evidence.FromManifestSHA256 == source && r.Evidence.ToManifestSHA256 == target && source != target &&
		r.Evidence.FromGenerationSHA256 == reg.SourceGeneration && r.Evidence.ToGenerationSHA256 == reg.Generation &&
		!r.VerifiedAt.After(now) && now.Before(reg.Expires)
}

// The writer calls its ordinary exclusive check after appendStartFile has
// synced the receipt and directory, still inside appendClosedRecord. Its
// selector must remain live until that checked publication returns.
func (h *ins01StageHolders) rollbackRead(ctx context.Context) (ins01RollbackReadback, error) {
	var zero ins01RollbackReadback
	if !INS01RollbackPair || h == nil || h.live == nil || h.lost.Load() || h.state.data == nil || h.data.Load() == nil ||
		h.agent.Load() == nil || upgradeReviewExpired(ctx) || h.live(ctx) != nil || !h.held(ctx, false) {
		return zero, ErrRecoveryRequired
	}
	o := h.stage.Load()
	if o == nil || o.reviewed != h.reviewed || o.state != h.state || o.failed.Load() || o.retired.Load() || !o.admissionClosed.Load() {
		return zero, ErrRecoveryRequired
	}
	stages, err := o.result()
	if err != nil || stages.helperFrom == 0 || o.candidateFrom == 0 || o.candidateFrom >= stages.helperFrom ||
		stages.journal == nil || len(stages.journal.attempts) != 1 || stages.journal.attempts[0] != "0001-"+h.reviewed {
		return zero, ErrRecoveryRequired
	}
	dir := stages.journal.attempts[0]
	records := stages.journal.records[dir]
	if len(records) != 10 || records["helper_started.json"] == "" || records["rollback_intent.json"] == "" ||
		hash([]byte(records["plan.json"])) != h.reviewed {
		return zero, ErrRecoveryRequired
	}
	sel, err := upgradegrant.ReadRollbackSelector()
	if err != nil || sel == nil || !sel.Intact() {
		return zero, ErrRecoveryRequired
	}
	reg := sel.Registration()
	data := h.state.data
	j, err := scanUpgradeRecords(data)
	if err != nil || !ins01ObservationExtends(data.Name(), stages.journal, j) || len(j.records[dir]) != 11 ||
		reg.Binding.PlanSHA256 != h.reviewed || hash([]byte(records["rollback_intent.json"])) != reg.RollbackIntentSHA256 {
		return zero, ErrRecoveryRequired
	}
	raw := j.records[dir]["receipt.json"]
	stamp := j.stamps[data.Name()+"/service-upgrade/"+dir+"/receipt.json"]
	var r upgradegrant.RollbackReceipt
	if stamp.Ino == 0 || stamp.Size != int64(len(raw)) || !canonicalUpgradeRecord(raw, &r) ||
		!ins01RollbackMatches(r, reg, stages.times, ins01CycleManifest, ins01LaunchTarget, time.Now()) {
		return zero, ErrRecoveryRequired
	}
	g := o.evidence.Generation
	if g.SHA256() != reg.SourceGeneration || g.CgroupInode == r.RestoredCgroupInode || g.HelperSHA256 != ins01CycleAgent {
		return zero, ErrRecoveryRequired
	}
	g.CgroupInode = r.RestoredCgroupInode
	if !g.ValidQualificationGeneration() || g.SHA256() != reg.Generation || !sel.Intact() || h.live(ctx) != nil ||
		!h.held(ctx, false) || h.lost.Load() || o.failed.Load() || o.retired.Load() || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return ins01RollbackReadback{reg, hash([]byte(raw)), stamp}, nil
}

// Until the restored helper is released there is no rollback checkpoint.
// The ordinary guard still checks the owner on every call. Once a receipt
// exists, any malformed, replaced or unrelated record is terminal.
func (b *ins01InstallerBarrier) rollbackExclusive(ctx context.Context) error {
	h := b.guard
	o := h.stage.Load()
	if o == nil {
		return nil
	}
	if !INS01RollbackPair || o.failed.Load() || o.retired.Load() {
		return ErrRecoveryRequired
	}
	select {
	case <-o.done:
	default:
		return nil
	}
	present, err := h.verifiedEntry(ctx, "receipt.json")
	if err != nil || !present {
		return err
	}
	before, err := h.rollbackRead(ctx)
	if err != nil || b.progress.phase.Load() != 4 || !b.used.CompareAndSwap(false, true) {
		return ErrRecoveryRequired
	}
	q := ins01LaunchChallenge{Role: ins01ConfirmRollbackMeasurement, Reviewed: h.reviewed}
	_, err = ins01Call(ctx, b.exchange, false, q, func(a ins01LaunchAnswer) bool {
		return a.Query == q && a.Head == nil && a.Inventory == nil && a.Signature == nil
	})
	if err != nil || b.lost.Load() {
		return ErrRecoveryRequired
	}
	after, err := h.rollbackRead(ctx)
	if err != nil || before != after || b.lost.Load() || !b.rollback.CompareAndSwap(nil, &after) {
		return ErrRecoveryRequired
	}
	b.passed.Store(true)
	return nil
}

// Keep the stopped-agent lock mandatory until the authenticated preflight
// AND a matching installed selector permit handoff. Once seen, retain the
// same selector inode through the final measurement.
func (m *ins01RollbackMeasurement) protected(ctx context.Context, h *ins01StageHolders, o *stageObserver) bool {
	if !INS01RollbackPair || o.retired.Load() || o.failed.Load() {
		return false
	}
	if !o.admissionClosed.Load() {
		return !m.ready.Load()
	}
	if m.selector.Load() == nil && h.held(ctx, true) {
		return true
	}
	reg := m.registration.Load()
	if reg == nil || !m.ready.Load() || h.agent.Load() == nil {
		return false
	}
	if m.selector.Load() == nil {
		sel, err := upgradegrant.ReadRollbackSelector()
		if err != nil || sel == nil || sel.Registration() != *reg || !sel.Intact() {
			return false
		}
		m.selector.CompareAndSwap(nil, sel)
	}
	sel := m.selector.Load()
	return sel != nil && sel.Registration() == *reg && sel.Intact() && !upgradeReviewExpired(ctx)
}

// Invoked only inside the authenticated ServeObservationReady callback.
// The observation listener and CP observer can reach the stopped helper
// in either order. Wait under the existing deadline, without starting a job.
func (s *ins01LaunchSession) rollbackReady(ctx context.Context) error {
	if !INS01RollbackPair || s == nil || s.barrier == nil || ctx == nil || upgradeReviewExpired(ctx) {
		return s.fail()
	}
	m := &s.barrier.rollback
	for m.registration.Load() == nil {
		if s.observing(ctx) != nil {
			return s.fail()
		}
		select {
		case <-ctx.Done():
			return s.fail()
		case <-time.After(5 * time.Millisecond):
		}
	}
	reg := m.registration.Load()
	if s.observing(ctx) != nil || m.source.Load() == nil {
		return s.fail()
	}
	at, err := s.timeline.restart(ctx)
	if err != nil || !reg.Valid() || !reg.RollbackIntent.Equal(at) || !time.Now().Before(reg.Expires) ||
		s.observing(ctx) != nil || !rollbackSelectorClear(upgradegrant.ReadRollbackSelector) ||
		!m.ready.CompareAndSwap(false, true) || s.observing(ctx) != nil {
		return s.fail()
	}
	return nil
}

func (s *ins01LaunchSession) rollbackAnswer(ctx context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
	var zero ins01LaunchAnswer
	if !INS01RollbackPair || s == nil || s.barrier == nil || s.barrier.arrived == nil || s.barrier.measured == nil ||
		s.observing(ctx) != nil || q != (ins01LaunchChallenge{Role: ins01ConfirmRollbackMeasurement, Reviewed: s.timeline.draft.reviewed}) {
		return zero, s.fail()
	}
	b := s.barrier
	m := &b.rollback
	reg := m.registration.Load()
	if reg == nil || !m.ready.Load() || m.progress.phase.Load() != 4 || !b.used.CompareAndSwap(false, true) {
		return zero, s.fail()
	}
	before, err := s.holder.Load().rollbackRead(ctx)
	if err != nil || before.registration != *reg || !m.readback.CompareAndSwap(nil, &before) || s.observing(ctx) != nil {
		return zero, s.fail()
	}
	close(b.arrived)
	select {
	case <-ctx.Done():
		return zero, s.fail()
	case <-b.measured:
	}
	after, err := s.holder.Load().rollbackRead(ctx)
	if err != nil || after != before || s.observing(ctx) != nil || !m.matched.CompareAndSwap(false, true) {
		return zero, s.fail()
	}
	return ins01LaunchAnswer{Query: q}, nil
}

func (s *ins01LaunchSession) observeRollback(ctx context.Context, sample INS01ObservationInput, head machines.UpgradeIssuerHead,
	submit func(context.Context, machines.UpgradeHeartbeatEvidence) error) error {
	if !INS01RollbackPair || s == nil || s.barrier == nil || submit == nil || s.observing(ctx) != nil ||
		s.timeline.draft.in.catalog.Initial.ManifestSHA256 != ins01CycleManifest || sample.PlanSHA256 != s.timeline.draft.reviewed ||
		sample.ManifestSHA256 != ins01LaunchTarget || sample.TargetSHA256 != ins01LaunchAgent || head.HeadSHA256 != sample.IssuerHeadSHA256 {
		return s.fail()
	}
	b := s.barrier
	m := &b.rollback
	comparison := m.comparison.Load()
	if comparison == nil {
		return s.fail()
	}
	confirm := func(step context.Context, e machines.UpgradeHeartbeatEvidence) error {
		if s.observing(step) != nil || e.Head != head || e.Forward != nil || e.Rollback == nil ||
			e.Rollback.TargetManifest != sample.ManifestSHA256 || e.Rollback.TargetHelper != sample.TargetSHA256 {
			return s.fail()
		}
		reg := e.Rollback.Registration
		if !reg.Valid() || reg.Binding.PlanSHA256 != sample.PlanSHA256 || reg.Binding.FromReceiptSHA256 != sample.InstallSHA256 ||
			reg.Node != sample.Enrollment.Node || reg.Certificate != sample.Enrollment.Fingerprint || reg.SourceGeneration != sample.Enrollment.Generation ||
			reg.IssuerHeadSHA256 != head.HeadSHA256 || reg.RollbackIntentSHA256 != hash([]byte(e.Rollback.IntentRecord)) ||
			!time.Now().Before(e.ReviewUntil) || comparison.before(step, sample.Enrollment.Node, s.timeline.draft.source.node, head, reg) != nil ||
			!time.Now().Before(e.ReviewUntil) || s.observing(step) != nil || !m.registration.CompareAndSwap(nil, &reg) ||
			submit(step, e) != nil || !m.ready.Load() || s.observing(step) != nil {
			return s.fail()
		}
		select {
		case <-step.Done():
			return s.fail()
		case <-b.arrived:
		}
		pin := m.readback.Load()
		if pin == nil || pin.registration != reg || !b.used.Load() || s.observing(step) != nil {
			return s.fail()
		}
		return nil
	}
	var restored runningUpgradeUnits
	if ins01ObserveRollback(ctx, sample, ins01CycleManifest, s.rollbackCaptured, s.timeline.restart, confirm, &restored, comparison) != nil ||
		m.readback.Load() == nil || m.selector.Load() == nil || s.observing(ctx) != nil ||
		!m.restored.CompareAndSwap(nil, &restored) {
		return s.fail()
	}
	close(b.measured)
	return nil
}
