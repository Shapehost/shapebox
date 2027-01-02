//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"maps"
	"reflect"
	"slices"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func (r *ins01ForwardReportReview) reaped(ctx context.Context) bool {
	s := r.session
	if s == nil || s.timeline == nil || s.timeline.draft == nil || s.barrier == nil || s.process != nil || s.phase != "retirement" ||
		!s.started.Load() || !s.announced.Load() || !s.ended.Load() || s.failed.Load() || !s.barrier.used.Load() || !s.relay.intact() ||
		!s.timeline.holds(ctx) || r.owner == nil || !r.owner.hasTarget() {
		return false
	}
	t, q := s.timeline, s.barrier.qualification
	h, o := s.holder.Load(), t.stage.Load()
	return h != nil && !h.lost.Load() && o != nil && h.stage.Load() == o && !o.failed.Load() && o.retired.Load() && o.admissionClosed.Load() &&
		t.record.Load() != nil && t.slot.Load() != nil && validHash(t.slot.Load().commitment()) &&
		q != nil && q.released.Load() && q.gate != nil && q.gate.finished.Load() && q.gate.refusal.Load() == nil &&
		s.barrier.start != nil && s.barrier.start.finished.Load() && s.barrier.start.refusal.Load() == nil &&
		t.draft.authorities != nil && t.draft.authorities.protected(ctx) && t.draft.in.protected(ctx) == nil
}

func (r *ins01ForwardReportReview) guard(ctx context.Context) bool {
	if r == nil || r.lost.Load() || !r.reaped(ctx) || r.data == nil || r.fleet == nil || !r.worker.intact(ctx) ||
		!r.fleet.Intact() || !r.owner.units.process.holdsFleet(ctx, r.fleet.HeldBy) || !r.session.timeline.draft.in.roots.intact() ||
		!rollbackSelectorClear(upgradegrant.ReadRollbackSelector) {
		if r != nil {
			r.lost.Store(true)
		}
		return false
	}
	st, err := lockedUpgradeDataStamp(r.data)
	if err != nil || st != r.dataStamp || !r.worker.intact(ctx) || !r.fleet.Intact() || !r.reaped(ctx) {
		r.lost.Store(true)
		return false
	}
	return true
}

func (r *ins01ForwardReportReview) fresh(ctx context.Context) bool {
	if !r.guard(ctx) || r.journal == nil || r.marker == nil {
		return false
	}
	report := upgradeReport(r.terminal)
	after, err := scanUpgradeJournal(r.data, &report)
	if err != nil || !ins01SameReportJournal(r.journal, after, r.marker.state.Name()) || !cleanUpgradeStart(r.marker.state) || !r.guard(ctx) {
		r.lost.Store(true)
		return false
	}
	return true
}

// Across heartbeat requests only identity persistence may change this
// directory's ctime and size. Its retained inode, the terminal marker and
// every other journal stamp remain exact. The synchronous production
// inspector takes its own full stamps and does not apply this exception.
func ins01SameReportJournal(before, after *upgradeJournalSnapshot, state string) bool {
	if before == nil || after == nil || state == "" {
		return false
	}
	a, ok := before.stamps[state]
	b, other := after.stamps[state]
	if !ok || !other || a.Dev == 0 || a.Ino == 0 || a.Dev != b.Dev || a.Ino != b.Ino {
		return false
	}
	copy := *after
	copy.stamps = maps.Clone(after.stamps)
	copy.stamps[state] = a
	return reflect.DeepEqual(before, &copy)
}

func (r *ins01ForwardReportReview) running(ctx context.Context, plan Plan, digest string) (runningUpgradeUnits, error) {
	if !r.fresh(ctx) {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	u, err := observeRunningUpgrade(ctx, plan, digest)
	if err != nil || digest != ins01LaunchAgent || u != r.owner.units || !r.fresh(ctx) {
		return runningUpgradeUnits{}, ErrRecoveryRequired
	}
	return u, nil
}

func (r *ins01ForwardReportReview) generation(ctx context.Context, pid int) (hostruntime.GenerationObservation, error) {
	if pid != r.owner.units.process.pid || !r.fresh(ctx) {
		return hostruntime.GenerationObservation{}, ErrRecoveryRequired
	}
	g, err := runningHelperGeneration(ctx, pid)
	if err != nil || !g.Valid() || !g.RestrictedNetwork || g.SHA256 != r.owner.reg.Generation || !r.fresh(ctx) {
		return hostruntime.GenerationObservation{}, ErrRecoveryRequired
	}
	return g, nil
}

// Select the one successor from the supervisor's retained intent and
// journal, before an exchange can supply any report bytes. The entire
// history is replayed with the original independently pinned archives.
func ins01CompletedSnapshot(ctx context.Context, source upgradeCurrentSource, initial, historical string, report upgradegrant.Terminal, journal *upgradeJournalSnapshot) (upgradeSnapshot, error) {
	var zero upgradeSnapshot
	if upgradeReviewExpired(ctx) || journal == nil || len(journal.attempts) != 1 || !report.Valid() ||
		journal.attempts[0] != "0001-"+report.Plan || len(historical) == 0 || len(historical) > 128<<10 {
		return zero, ErrRecoveryRequired
	}
	inv := upgradeInventory{NodeID: source.NodeID, Witness: source.Witness, LatestSHA256: hash([]byte(initial))}
	snapshot, err := inv.authenticate([]byte(initial))
	if err != nil || snapshot.HeadSHA256 != snapshot.InstallReceiptSHA256 || snapshot.InstallReceiptSHA256 != hash([]byte(source.Initial.Completion)) ||
		snapshot.InstallReceiptSHA256 != hash([]byte(journal.install["complete.json"])) || snapshot.InstallIntentSHA256 != hash([]byte(journal.install["intent.json"])) {
		return zero, ErrRecoveryRequired
	}
	records := journal.records[journal.attempts[0]]
	var proof upgradeHistoricalProof
	var receipt upgradeJournalReceipt
	if !canonicalUpgradeRecord(historical, &proof) || proof.NodeID != source.NodeID || proof.HeadReceiptSHA256 != snapshot.HeadSHA256 ||
		!canonicalUpgradeRecord(records["receipt.json"], &receipt) || !receipt.ValidCompletion() || !upgradeReport(report).matchesReceipt(records["receipt.json"]) ||
		!receipt.Completion.StageTimes[0].Equal(proof.IntentTime) {
		return zero, ErrRecoveryRequired
	}
	snapshot.HeadSHA256 = report.Receipt
	_, err = source.replaySnapshot(ctx, snapshot, []string{historical}, func(s upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		return journal.terminalConsumption(upgradeJournalPins{s.InstallIntentSHA256, s.InstallReceiptSHA256, s.HeadSHA256}, verify, report)
	})
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	return snapshot, nil
}

func (r *ins01ForwardReportReview) prepare(ctx context.Context) string {
	if !r.guard(ctx) {
		return "report-guard"
	}
	t := r.session.timeline
	d, f := t.draft, r.owner
	at, err := t.intent(ctx)
	if err != nil || !at.Equal(f.reg.Intent) || f.reg.Pending != r.terminal.Pending() || f.reg.Node != d.scope.node || f.reg.Certificate != d.in.enrolled ||
		len(d.in.rows) != 1 || hash([]byte(d.in.rows[0])) != d.authorities.report.HeadSHA256 ||
		f.reg.TargetManifest != ins01LaunchTarget || f.reg.TargetHelper != ins01LaunchAgent {
		return "report-intent"
	}
	proof := upgradeHistoricalProof{t.stage.Load().evidence, at}
	raw, err := json.Marshal(proof)
	if err != nil || hash(raw) != t.record.Load().Historical || proof.Generation.SHA256() != f.reg.SourceGeneration {
		return "report-history"
	}
	r.historical = string(raw)
	report := upgradeReport(r.terminal)
	r.journal, err = scanUpgradeJournal(r.data, &report)
	if err != nil || !r.journal.matchesForwardReceipt(d.next.Plan, report, proof.upgradePlanEvidence, r.observed) {
		return "report-journal"
	}
	r.marker, err = openUpgradeReportMarker(r.data)
	if err != nil {
		return "report-marker"
	}
	// Close on preparation refusal; a successful caller retains both open
	// marker descriptors through the commit and the final postcheck.
	ready := false
	defer func() {
		if !ready {
			r.marker.close()
			r.marker = nil
		}
	}()
	m, ok := upgradegrant.ParseTerminal(r.marker.raw)
	if !ok || m != r.terminal || !r.fresh(ctx) {
		return "report-marker"
	}
	var plan upgradeJournalPlan
	records := r.journal.records["0001-"+r.terminal.Plan]
	if !canonicalUpgradeRecord(records["plan.json"], &plan) {
		return "report-plan"
	}
	envelope, err := json.Marshal(plan.Authorization)
	if err != nil || hash(envelope) != r.terminal.Authorization {
		return "report-authorization"
	}
	r.envelope, r.receipt = string(envelope), records["receipt.json"]
	snapshot, err := ins01CompletedSnapshot(ctx, d.in.catalog, d.authorities.envelope, r.historical, r.terminal, r.journal)
	if err != nil || !r.fresh(ctx) {
		return "report-snapshot-history"
	}
	// This signer is isolated rehearsal trust retained by the supervisor.
	// It signs only the locally selected, fully replayed completed head.
	body, err := json.Marshal(snapshot)
	if err != nil {
		return "report-snapshot"
	}
	a := d.authorities
	if _, err := a.head(ctx); err != nil || !r.fresh(ctx) {
		return "report-snapshot-issuer"
	}
	a.mu.Lock()
	var signature []byte
	if a.liveLocked(ctx) && len(a.inventoryKey) == ed25519.PrivateKeySize {
		signature = ed25519.Sign(a.inventoryKey, append([]byte(upgradeSnapshotDomain), body...))
	}
	a.mu.Unlock()
	if !ed25519.Verify(a.inventoryPublic, append([]byte(upgradeSnapshotDomain), body...), signature) || !r.fresh(ctx) {
		return "report-snapshot-signature"
	}
	encoded, err := json.Marshal(signedUpgradeSnapshot{snapshot, base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil {
		return "report-snapshot-encode"
	}
	r.reply = upgradeCurrentReply{Envelope: string(encoded), Proofs: []string{r.historical}}
	// Arm the completed history now. Run the full live comparison only
	// inside the authenticated heartbeat, avoiding a competing helper probe.
	ready = true
	return ""
}

func (r *ins01ForwardReportReview) responder(capability []byte) upgradeCurrentResponder {
	d := r.session.timeline.draft
	a := d.authorities
	latest := r.reply.digest()
	return upgradeCurrentResponder{catalog: d.in.catalog, issuer: d.in.witness.Key, latest: latest,
		observe: func(ctx context.Context) (upgradeCurrentReply, error) {
			if !r.fresh(ctx) || r.reply.digest() != latest {
				return upgradeCurrentReply{}, ErrRecoveryRequired
			}
			return upgradeCurrentReply{Envelope: r.reply.Envelope, Proofs: slices.Clone(r.reply.Proofs)}, nil
		},
		sign: func(ctx context.Context, msg []byte) ([]byte, error) {
			prefix := []byte(upgradeFirstReportDomain)
			if len(msg) != len(prefix)+32+128 || !bytes.HasPrefix(msg, prefix) || string(msg[len(prefix)+32:]) != hash(capability)+latest || !r.fresh(ctx) {
				return nil, ErrRecoveryRequired
			}
			var nonce [32]byte
			copy(nonce[:], msg[len(prefix):len(prefix)+32])
			step, done, ok := a.step(ctx, d.scope.node, nonce)
			if !ok {
				return nil, ErrRecoveryRequired
			}
			defer done()
			a.mu.Lock()
			var sig []byte
			if a.liveLocked(step) && len(a.inventoryKey) == ed25519.PrivateKeySize {
				sig = ed25519.Sign(a.inventoryKey, msg)
			}
			a.mu.Unlock()
			if len(sig) != ed25519.SignatureSize || !r.fresh(step) {
				return nil, ErrRecoveryRequired
			}
			return sig, nil
		},
	}
}

func (r *ins01ForwardReportReview) inspect(ctx context.Context, raw []byte, commit func(context.Context, INS01ReportEvidence) error) error {
	if commit == nil {
		return ErrRecoveryRequired
	}
	report, ok := upgradegrant.ParseTerminal(raw)
	if !ok || report != r.terminal || !r.fresh(ctx) {
		return ErrRecoveryRequired
	}
	d := r.session.timeline.draft
	if at, err := r.session.timeline.intent(ctx); err != nil || !at.Equal(r.owner.reg.Intent) || !r.fresh(ctx) {
		return ErrRecoveryRequired
	}
	// Preserve the production inspector's complete composition, adding only
	// equality with the invocations independently observed at qualification.
	live := runningReportReview{r.running, r.generation}
	called := false
	err := d.in.witness.reviewFirstReportLocked(ctx, r.data, d.in.roots.opt, d.in.catalog, d.in.prior, d.in.rows,
		d.scope.node, raw, r.responder(raw), r.files, r.historical, &live, func(step context.Context, evidence runningReportEvidence) error {
			if called || !r.matches(evidence, raw) || !r.fresh(step) {
				return ErrRecoveryRequired
			}
			called = true
			if commit(step, INS01ReportEvidence{Envelope: []byte(r.envelope), Receipt: []byte(r.receipt)}) != nil {
				return ErrRecoveryRequired
			}
			if !r.fresh(step) {
				return ErrRecoveryRequired
			}
			return nil
		})
	if err != nil || !called || !r.fresh(ctx) {
		return ErrRecoveryRequired
	}
	at, err := r.session.timeline.intent(ctx)
	if err != nil || !at.Equal(r.owner.reg.Intent) || !r.fresh(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

func (r *ins01ForwardReportReview) matches(e runningReportEvidence, raw []byte) bool {
	d := r.session.timeline.draft
	h := d.authorities.report
	return e.node == d.scope.node && e.capabilitySHA256 == hash(raw) && e.generation == r.owner.reg.Generation &&
		e.sourceGeneration == r.owner.reg.SourceGeneration && e.intentTime.Equal(r.owner.reg.Intent) && e.fromReceipt == h.InstallSHA256 &&
		e.issuer.Report == upgradeReport(r.terminal) && e.issuer.Receipt == r.receipt && e.issuer.Envelope == r.envelope &&
		e.issuer.InstallSHA256 == h.InstallSHA256 && e.issuer.PublicKey == h.PublicKey && e.issuer.Head == (upgradeIssuerHead{h.Sequence, h.HeadSHA256}) &&
		e.issuer.CanonicalBytes == h.CanonicalBytes && e.issuer.Sequence == h.Sequence
}
