//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// INS01Recovered describes only a local, synced crash-recovery receipt and
// retirement of the exact selector. It grants no readiness, inventory
// promotion, audit coverage or permission to release the occupied owner.
type INS01Recovered struct {
	Plan, Receipt, Generation, LastStage, Outcome string
	Count                                         int
}

func (r INS01Recovered) valid() bool {
	return r.Count == 8 && r.Outcome == "rolled_back" && validHash(r.Plan) && validHash(r.Receipt) &&
		validHash(r.Generation) && validHash(r.LastStage)
}

// The writer builds bytes from the original observations, installed forms
// and actual restored generation. Never synthesize a helper_started stage
// to use the ordinary seven- or nine-stage publication path.
type ins01CrashReceipt struct {
	dir    string
	raw    string
	record upgradegrant.RollbackReceipt
	result INS01Recovered
}

func (r *ins01CrashRestore) buildReceipt(tail upgradeInterruptedTail, reg upgradegrant.RollbackHeartbeatRegistration, ino uint64, at time.Time) (ins01CrashReceipt, error) {
	var zero ins01CrashReceipt
	if r == nil || r.restored == nil {
		return zero, ErrRecoveryRequired
	}
	p, b := r.proof, r.plan.Binding
	j := r.restored.journal
	if !reg.Valid() || !r.in.validObservations(p) || len(r.in.prior) != 7 || len(tail.Records) != 9 ||
		j == nil || len(j.attempts) != 1 || j.attempts[0] != tail.Directory || !maps.Equal(j.records[tail.Directory], tail.Records) ||
		!reflect.DeepEqual(tail.Proof, p) || tail.NodeID != p.NodeID || tail.Reviewed != r.in.reviewed ||
		!r.in.matchesSettledPlan(p, tail.Directory) || !r.source.matches(r.in.pins, p, r.plan) ||
		activeRollbackPredecessor(p, 7) != "swapped" || checkUpgradeRollbackIntent(r.in.settled, tail) != nil ||
		!reg.Intent.Equal(p.IntentTime) || !reg.RollbackIntent.Equal(r.restored.intentAt) || !reg.Expires.Equal(p.CertificateExpires) ||
		reg.Node != p.NodeID || reg.Binding.PlanSHA256 != tail.Reviewed || reg.Binding.FromReceiptSHA256 != p.HeadReceiptSHA256 ||
		reg.Binding.AuthorizationSHA256 != b.AuthorizationSHA256 || reg.SourceGeneration != b.GenerationSHA256 ||
		reg.RollbackIntentSHA256 != hash([]byte(tail.Records["rollback_intent.json"])) ||
		p.IntentTime.Before(r.plan.Authorization.Payload.IssuedAt) || r.in.target.Size != b.TargetAgentSize ||
		at.Before(r.restored.intentAt) || !at.Before(reg.Expires) || at.After(time.Now()) || !time.Now().Before(reg.Expires) {
		return zero, ErrRecoveryRequired
	}
	plan, err := json.Marshal(r.plan)
	if err != nil || string(plan) != tail.Records["plan.json"] {
		return zero, ErrRecoveryRequired
	}
	want, err := expectedUpgradeGeneration(r.plan, p, true, ino)
	if err != nil || !want.ValidQualificationGeneration() || want.SHA256() != reg.Generation {
		return zero, ErrRecoveryRequired
	}
	e := upgradeCompletionEvidence{proof: p, pins: r.in.pins, initial: r.in.initial, target: r.in.target, forms: r.restored.forms,
		generation: reg.Generation, observed: at, times: append(slices.Clone(r.in.prior), r.restored.intentAt)}
	c, err := e.replacementEvidence(tail.Records, b, true)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	record := upgradegrant.RollbackReceipt{UnverifiedReceipt: upgradegrant.UnverifiedReceipt{
		Binding: reg.Binding, Stages: append(upgradegrant.CompletedStages()[:7], "rollback_intent"),
		LastStageSHA256: reg.RollbackIntentSHA256, Outcome: "rolled_back", Evidence: *c,
	}, RestoredCgroupInode: ino, VerifiedAt: at}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > 16<<10 || !record.MatchesSwappedHistory() || !r.in.pins.matchesRollbackEvidence(p, b, &record) {
		return zero, ErrRecoveryRequired
	}
	out := INS01Recovered{Plan: record.Binding.PlanSHA256, Receipt: hash(raw), Generation: c.ToGenerationSHA256,
		LastStage: record.LastStageSHA256, Outcome: record.Outcome, Count: len(record.Stages)}
	if !out.valid() {
		return zero, ErrRecoveryRequired
	}
	return ins01CrashReceipt{tail.Directory, string(raw), record, out}, nil
}

// Recheck the retained journal window and the independently confirmed POST.
// The normal witness accepts only its two live restart points. Do not feed
// an eight-link record to it or claim a separately signed successor.
func (s *ins01CrashServices) receiptHealth(r *ins01CrashRestore) bool {
	h, reg, u := s.Hold, s.Registration, s.Units
	if h == nil || !h.attempted || !reg.Valid() || h.reader.clock == nil || h.reader.read == nil || h.units != u || h.helper.process != u.process ||
		h.helper.helper != u.helper || h.helper.forwarding != u.forwarding || !u.node.validInvocation() ||
		!h.baseline.matchesRestoredHelper(r.proof, h.helper, reg.Generation) ||
		!h.confirmation.Matches(reg, u.node.invocation) || h.confirmation != canonicalRollbackConfirmation(h.confirmation) ||
		h.confirmation.Registration != reg || s.VerifiedAt.Before(h.confirmation.AcceptedAt) ||
		s.VerifiedAt.After(time.Now()) || !s.VerifiedAt.Before(reg.Expires) || !time.Now().Before(reg.Expires) {
		return false
	}
	b, w := h.baseline, h.window
	return b.plan == reg.Binding.PlanSHA256 && b.bootID == u.bootID && w.bootID == b.bootID && w.cursor == b.cursor &&
		b.from == w.from && b.from <= h.dispatch && h.dispatch <= w.started && w.started == u.node.started &&
		w.pid == u.node.MainPID && w.invocation == u.node.invocation && validHash(b.digest) &&
		len(h.journal) <= nodeJournalMaxBytes && anchorDigest([]byte(h.journal)) == b.digest && w.verify([]byte(h.journal)) == nil
}

// Read the current service journal from the original pre-start cursor.
// Later output is allowed only if the full stream still passes the restart
// checks and retains every previously verified row, in order.
func (s *ins01CrashServices) compareJournal(ctx context.Context) error {
	h := s.Hold
	_, err := h.reader.checkWindow(ctx, h.baseline, h.window, func(w nodeJournalWindow, raw []byte) error {
		ordered, err := w.verifiedModernJournal(raw)
		if err != nil || !strings.HasPrefix(ordered, h.journal) {
			return ErrRecoveryRequired
		}
		return nil
	})
	return err
}

// Inspect the writer's exact expected snapshot, including inode stamps.
// scanUpgradeJournal additionally requires empty staging and absence of
// pending, acknowledgement and temporary acknowledgement files.
func (p ins01CrashReceipt) readback(stage *terminalStage, agent upgradeJournalStamp, expected *upgradeJournalSnapshot) error {
	if !stage.intact() || agent.Ino == 0 || expected == nil || len(expected.attempts) != 1 ||
		expected.attempts[0] != p.dir || !p.result.valid() {
		return ErrRecoveryRequired
	}
	actual, err := scanUpgradeJournal(stage.data, nil)
	if err != nil {
		return ErrRecoveryRequired
	}
	state := stage.data.Name() + "/service-agent"
	live := actual.stamps[state]
	if live.Dev != agent.Dev || live.Ino != agent.Ino || actual.stamps[stage.dir.Name()].Ino != stage.inode {
		return ErrRecoveryRequired
	}
	delete(actual.stamps, state)
	delete(actual.stamps, stage.dir.Name())
	records := actual.records[p.dir]
	raw := records["receipt.json"]
	stamp := actual.stamps[stage.data.Name()+"/service-upgrade/"+p.dir+"/receipt.json"]
	var parsed upgradegrant.RollbackReceipt
	if !reflect.DeepEqual(actual, expected) || len(records) != 10 || raw != p.raw || hash([]byte(raw)) != p.result.Receipt ||
		stamp.Ino == 0 || stamp.Size != int64(len(raw)) || !canonicalUpgradeRecord(raw, &parsed) ||
		!parsed.MatchesSwappedHistory() || !reflect.DeepEqual(parsed, p.record) || !stage.intact() {
		return ErrRecoveryRequired
	}
	return nil
}

// compareReceipt brackets the optional disk read with fresh observations
// of both processes and the full source generation. The original owner
// and identity checks must also survive the sample on both sides.
func (s *ins01CrashServices) compareReceipt(ctx context.Context, r *ins01CrashRestore, protect func(context.Context) error, inspect func() error) error {
	if upgradeReviewExpired(ctx) || protect == nil || protect(ctx) != nil {
		return ErrRecoveryRequired
	}
	h, u, reg := s.Hold, s.Units, s.Registration
	want := r.proof.Generation
	if !s.receiptHealth(r) || u.cgroupInode == 0 || u.cgroupInode == want.CgroupInode || u.cgroupDevice != want.CgroupDevice ||
		u.process.executable != r.original.process.executable || u.nodeProcess.executable != u.process.executable {
		return ErrRecoveryRequired
	}
	want.CgroupInode = u.cgroupInode
	step, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	got, err := h.live.compareProcesses(step, r.proof.Installed, r.proof.Generation.BootID, r.original.process.executable,
		func(g hostruntime.GenerationObservation) bool {
			return g.RestrictedNetwork && g.SHA256 == reg.Generation && g.Generation.ValidQualificationGeneration() &&
				reflect.DeepEqual(g.Generation, want)
		}, func(current runningUpgradeUnits) error {
			if current != u || s.compareJournal(step) != nil || inspect != nil && inspect() != nil {
				return ErrRecoveryRequired
			}
			return nil
		})
	if err != nil || got != reg.Generation || upgradeReviewExpired(step) || protect(step) != nil || upgradeReviewExpired(step) {
		return ErrRecoveryRequired
	}
	return nil
}

// The direct supervisor calls settle synchronously inside recoverCrash.
// A failed write, failed sync or lost observation can leave a receipt.
// Consume the single attempt before any publication and never compensate.
func (s *ins01CrashServices) settle(ctx context.Context, r *ins01CrashRestore) (INS01Recovered, string) {
	var zero INS01Recovered
	if r == nil || r.restored == nil || r.restored.consumed {
		return zero, "crash-receipt-consumed"
	}
	r.restored.consumed = true
	if s == nil || !s.used.Load() || s.Why != "" || s.Check == nil || s.Selector == nil || s.Hold == nil ||
		!INS01EligiblePair || INS01RollbackPair || !r.restored.nodeAttempted || r.restored.verified != nil ||
		r.roots == nil || r.roots.data == nil || r.in.stage == nil || r.in.stage.data != r.roots.data ||
		r.agent == nil || r.agent.identity == nil || r.agent.identity.state == nil || r.agent.lock == nil ||
		r.agent.lock.held != nil || r.held == nil || r.lease == nil || r.refs == nil || upgradeReviewExpired(ctx) {
		return zero, "crash-receipt-input"
	}
	h, reg, selector := s.Hold, s.Registration, s.Selector
	agent := r.agent.identity.stateStamp
	if r.in.pins.manifestSHA256 != ins01CycleManifest || r.proof.Installed.Agent.SHA256 != ins01CycleAgent ||
		r.plan.Binding.ManifestSHA256 != ins01LaunchTarget || r.plan.Binding.TargetAgentSHA256 != ins01LaunchAgent ||
		r.issuer.Count != 1 || r.issuer.SHA256 != reg.IssuerHeadSHA256 || reg.Certificate != r.start.certificate ||
		r.start.certificate != r.input.enrolled || !s.receiptHealth(r) || selector.Registration() != reg ||
		!selector.Intact() || agent.Ino == 0 || s.Check(ctx) != nil {
		return zero, "crash-receipt-health"
	}
	now, err := h.reader.clock()
	if err != nil || now < h.window.until || h.baseline.remaining(now) == 0 {
		return zero, "crash-receipt-clock"
	}
	ctx, end := context.WithDeadline(ctx, reg.Expires)
	defer end()
	ctx, cancel := context.WithTimeout(ctx, h.baseline.remaining(now))
	defer cancel()
	tail, err := r.tail(ctx)
	if err != nil {
		return zero, "crash-receipt-prefix"
	}
	p, err := r.buildReceipt(tail, reg, s.Units.cgroupInode, s.VerifiedAt)
	if err != nil {
		return zero, "crash-receipt-evidence"
	}
	confirmation, units := h.confirmation, s.Units
	owned := func(step context.Context) error {
		if upgradeReviewExpired(step) || s.Hold != h || s.Units != units || s.Selector != selector || s.Registration != reg ||
			s.VerifiedAt != p.record.VerifiedAt || h.confirmation != confirmation || !s.receiptHealth(r) ||
			r.held(step) != nil || !r.in.stage.intact() || !r.lease.Intact() || !units.process.holdsFleet(step, r.lease.HeldBy) ||
			!cleanUpgradeStart(r.agent.identity.state) || !upgradeAgentRecordAbsent(r.agent.identity.state, upgradeReportMarkerName) {
			return ErrRecoveryRequired
		}
		return nil
	}
	protected := func(step context.Context) error {
		if owned(step) != nil || !selector.Intact() || s.Check(step) != nil || !selector.Intact() || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	expected, err := scanUpgradeRecords(r.roots.data)
	if err != nil || !reflect.DeepEqual(expected, r.restored.journal) || protected(ctx) != nil {
		return zero, "crash-receipt-guard"
	}
	// appendClosedRecord updates only the private expected snapshot and
	// runs checked before writing and after both fsyncs, with the receipt
	// descriptor still pinned on the second call.
	checked := func(step context.Context) error {
		return s.compareReceipt(step, r, protected, nil)
	}
	written, marker, err := appendClosedRecord(ctx, r.in.stage, expected, p.dir, "receipt.json", []byte(p.raw),
		true, nil, checked, (*os.File).Sync)
	if err != nil || marker != nil || written != expected ||
		!ins01ObservationExtends(r.roots.data.Name(), r.restored.journal, written) || upgradeReviewExpired(ctx) {
		return zero, "crash-receipt-append"
	}
	read := func() error { return p.readback(r.in.stage, agent, written) }
	if protected(ctx) != nil || read() != nil || protected(ctx) != nil {
		return zero, "crash-receipt-readback"
	}
	// Only the original selector and a matching live CP confirmation can
	// enter this check. Do not reacquire the selector from its pathname.
	if selector.RetireINS01Swapped(p.record, confirmation, units.node.invocation, func() error {
		return s.compareReceipt(ctx, r, protected, read)
	}) != nil {
		return zero, "crash-receipt-retire"
	}
	// Check is deliberately valid only while the selector is present.
	// Keep the parent's locks and fleet, and prove absence after unlink.
	retired := func(step context.Context) error {
		if owned(step) != nil || !rollbackSelectorClear(upgradegrant.ReadRollbackSelector) ||
			checkRestoredIdentity(step, r.roots.data, r.start, r.agent.identity, reg, true) != nil || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if s.compareReceipt(ctx, r, retired, read) != nil {
		return zero, "crash-receipt-retired"
	}
	// Historical replay is a final independent comparison only. It never
	// supplies startup, publication or selector-retirement authority.
	tail.Records = written.records[p.dir]
	if !r.in.pins.matchesSwappedHistory(r.in.settled, tail, r.in.initial, r.source, p.result.Receipt) ||
		retired(ctx) != nil || read() != nil || upgradeReviewExpired(ctx) {
		return zero, "crash-receipt-history"
	}
	return p.result, ""
}
