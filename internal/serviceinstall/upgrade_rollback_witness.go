package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Unsigned. The external custodian must retain the predecessor, independently
// verify health and review the exact successor before signing or promotion.
type rollbackSnapshotProposal struct {
	previous string
	snapshot upgradeSnapshot
	proofs   []string
}

// Retained by the independent observer for a single restart. The caller
// requesting a signature supplies none of these measurements. Protect the
// pre-start anchor and the invocation window together with the receipt.
type rollbackWitnessEvidence struct {
	confirmation                             upgradegrant.RollbackHeartbeatConfirmation
	dispatch                                 uint64
	historical, receipt, journal, generation string
	baseline                                 nodeHealthBaseline
	window                                   nodeJournalWindow
}

// The two scanners cover separate protected views: the retained predecessor
// and the complete successor. Signing never changes the current head.
type rollbackSnapshotSigner struct {
	// Read the separately retained operator observation without providing
	// expected values from the installation or the health record.
	operator     func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error)
	audited      upgradegrant.RollbackHeartbeatConfirmation
	issuerPrefix upgradeIssuerHead
	rows         []string
	fetchIssuer  func(context.Context, string, string, [32]byte) (upgradeIssuerHead, []byte, error)
	prior        upgradeCurrentResponder
	scan         upgradeScanner
	observe      func(context.Context) (rollbackWitnessEvidence, error)
}

// withRollbackAudit runs off-node after a detached checkpoint covers the
// confirmation, outside the live exchange and the signing deadline. Give it
// the separately retained operator confirmation and an audit reader pool.
// The signer retains no pool, session or checkpoint material. Its operator
// callback must still reopen the independent archive on every review.
func (s rollbackSnapshotSigner) withRollbackAudit(ctx context.Context, db *sql.DB, pins audit.RollbackAuditPins, retained upgradegrant.RollbackHeartbeatConfirmation) (rollbackSnapshotSigner, error) {
	if upgradeReviewExpired(ctx) || s.operator == nil || retained.Registration.Node != s.prior.catalog.NodeID ||
		s.audited != (upgradegrant.RollbackHeartbeatConfirmation{}) || pins.CheckRollbackConfirmation(ctx, db, retained) != nil ||
		upgradeReviewExpired(ctx) {
		return rollbackSnapshotSigner{}, ErrRecoveryRequired
	}
	archived, err := s.operator(ctx)
	if err != nil || upgradeReviewExpired(ctx) || canonicalRollbackConfirmation(archived) != canonicalRollbackConfirmation(retained) {
		return rollbackSnapshotSigner{}, ErrRecoveryRequired
	}
	s.audited = canonicalRollbackConfirmation(archived)
	return s, nil
}

func (e rollbackWitnessEvidence) matches(p rollbackSnapshotProposal, previous upgradeSnapshot) bool {
	return len(p.proofs) > 0 && e.historical == p.proofs[len(p.proofs)-1] && len(e.receipt) <= 16<<10 &&
		hash([]byte(e.receipt)) == p.snapshot.HeadSHA256 && e.validObservation(previous.NodeID, previous.HeadSHA256)
}

// Validate the links within a single observation before storage and again
// during witness review. Only signed history establishes the predecessor.
func (e rollbackWitnessEvidence) validObservation(node, previous string) bool {
	if len(e.historical) > 128<<10 || len(e.receipt) > 16<<10 || len(e.journal) > nodeJournalMaxBytes || !upgradeID.MatchString(node) {
		return false
	}
	var receipt upgradegrant.RollbackReceipt
	var proof upgradeHistoricalProof
	if !canonicalUpgradeRecord(e.receipt, &receipt) || !receipt.Valid() || receipt.Binding.FromReceiptSHA256 != previous ||
		receipt.Evidence.ToGenerationSHA256 != e.generation || decode([]byte(e.historical), &proof) != nil || proof.NodeID != node || proof.HeadReceiptSHA256 != previous {
		return false
	}
	canonical, err := json.Marshal(proof)
	if err != nil || string(canonical) != e.historical || !proof.IntentTime.Equal(receipt.Evidence.StageTimes[0]) || proof.Generation.SHA256() != receipt.Evidence.FromGenerationSHA256 || proof.Generation.CgroupInode == receipt.RestoredCgroupInode {
		return false
	}
	restored := proof.Generation
	restored.CgroupInode = receipt.RestoredCgroupInode
	if restored.SHA256() != e.generation {
		return false
	}
	b, w := e.baseline, e.window
	raw := []byte(e.journal)
	if !validHash(b.digest) || anchorDigest(raw) != b.digest {
		return false
	}
	if e.confirmation == (upgradegrant.RollbackHeartbeatConfirmation{}) {
		if w.verifyLegacy(raw) != nil {
			return false
		}
	} else {
		c := e.confirmation
		r := c.Registration
		times := receipt.Evidence.StageTimes
		if c != canonicalRollbackConfirmation(c) || !c.Matches(r, w.invocation) || w.verify(raw) != nil ||
			r.Node != node || r.Binding != receipt.Binding || r.RollbackIntentSHA256 != receipt.LastStageSHA256 ||
			r.Generation != e.generation || r.SourceGeneration != receipt.Evidence.FromGenerationSHA256 ||
			!r.Intent.Equal(proof.IntentTime) || !r.RollbackIntent.Equal(times[len(times)-1]) ||
			!r.Expires.Equal(proof.CertificateExpires) || !receipt.VerifiedAt.Before(r.Expires) || c.AcceptedAt.After(receipt.VerifiedAt) {
			return false
		}
	}
	return b.from <= e.dispatch && e.dispatch <= w.started && b.plan == receipt.Binding.PlanSHA256 && b.bootID == proof.Generation.BootID && w.bootID == b.bootID && w.cursor == b.cursor && w.from == b.from
}

func canonicalRollbackConfirmation(c upgradegrant.RollbackHeartbeatConfirmation) upgradegrant.RollbackHeartbeatConfirmation {
	r := &c.Registration
	r.Intent, r.RollbackIntent, r.Expires = r.Intent.UTC(), r.RollbackIntent.UTC(), r.Expires.UTC()
	c.AcceptedAt = c.AcceptedAt.UTC()
	return c
}

// The signed source archive determines the protocol. Never select legacy
// verification just because a confirmation was lost or stripped.
func (s rollbackSnapshotSigner) confirms(ctx context.Context, legacy bool, head upgradeIssuerHead, e rollbackWitnessEvidence) bool {
	if upgradeReviewExpired(ctx) {
		return false
	}
	c := e.confirmation
	if legacy {
		return c == (upgradegrant.RollbackHeartbeatConfirmation{})
	}
	if s.operator == nil || !c.Matches(c.Registration, e.window.invocation) || c.Registration.IssuerHeadSHA256 != head.SHA256 {
		return false
	}
	observed, err := s.operator(ctx)
	return err == nil && !upgradeReviewExpired(ctx) && canonicalRollbackConfirmation(observed) == c
}

// Only the offline inventory review needs signed audit coverage. Live
// restart checks use confirms before the checkpoint may exist.
func (s rollbackSnapshotSigner) confirmsHistory(ctx context.Context, legacy bool, head upgradeIssuerHead, e rollbackWitnessEvidence) bool {
	return (legacy || s.audited == e.confirmation) && s.confirms(ctx, legacy, head, e)
}

func (s rollbackSnapshotSigner) review(ctx context.Context, p rollbackSnapshotProposal) (rollbackWitnessEvidence, error) {
	var zero rollbackWitnessEvidence
	head, err := s.prior.read(ctx)
	if err != nil || len(head.Proofs)+1 != len(p.proofs) || !slices.Equal(head.Proofs, p.proofs[:len(head.Proofs)]) {
		return zero, ErrRecoveryRequired
	}
	catalog := s.prior.catalog
	inv := upgradeInventory{NodeID: catalog.NodeID, Witness: catalog.Witness, LatestSHA256: hash([]byte(head.Envelope))}
	previous, err := inv.authenticate([]byte(head.Envelope))
	if err != nil || previous.HeadSHA256 == p.snapshot.HeadSHA256 {
		return zero, ErrRecoveryRequired
	}
	expected := previous
	expected.HeadSHA256 = p.snapshot.HeadSHA256
	if expected != p.snapshot || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	evidence, err := s.observe(ctx)
	if err != nil || upgradeReviewExpired(ctx) || !evidence.matches(p, previous) {
		return zero, ErrRecoveryRequired
	}
	history, err := catalog.replaySnapshot(ctx, p.snapshot, p.proofs, s.scan)
	if err != nil || history.pins.restoredGeneration != evidence.generation || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	// Challenge the independent issuer for the complete grant chain. The
	// journal can omit unused grants, but every consumed grant must appear.
	issuer := upgradeIssuerWitness{Key: s.prior.issuer, Fetch: s.fetchIssuer}
	trust := []byte(catalog.Initial.RuntimeTrust)
	install := previous.InstallReceiptSHA256
	current, err := issuer.current(ctx, catalog.NodeID, install, hash(trust))
	if err != nil || verifyUpgradeIssuerHistory(catalog.NodeID, install, trust, s.issuerPrefix, current, s.rows, history.used) != nil {
		return zero, ErrRecoveryRequired
	}
	if !s.confirmsHistory(ctx, history.pins.sourceWithoutCompat, current, evidence) {
		return zero, ErrRecoveryRequired
	}
	return evidence, nil
}

// Verify again after the private signing operation. The custodian must
// still condition promotion on the retained predecessor and protect the
// ordered proofs with the new reply digest outside the observation store.
func (s rollbackSnapshotSigner) signRollback(ctx context.Context, p rollbackSnapshotProposal) (upgradeCurrentReply, error) {
	var zero upgradeCurrentReply
	if upgradeReviewExpired(ctx) || s.prior.sign == nil || p.previous != s.prior.latest || !validHash(p.snapshot.HeadSHA256) || len(p.proofs) == 0 || !boundedUpgradeProofs(p.proofs) {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !s.pinInputs(ctx) {
		return zero, ErrRecoveryRequired
	}
	r := &s.prior
	p.proofs = slices.Clone(p.proofs)
	before, err := s.review(ctx, p)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	body, err := json.Marshal(p.snapshot)
	if err != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	sig, err := r.sign(ctx, append([]byte(upgradeSnapshotDomain), body...))
	if err != nil || len(sig) != ed25519.SignatureSize || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	raw, err := json.Marshal(signedUpgradeSnapshot{Snapshot: p.snapshot, Signature: base64.RawURLEncoding.EncodeToString(sig)})
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	inv := upgradeInventory{NodeID: r.catalog.NodeID, Witness: r.catalog.Witness, LatestSHA256: hash(raw)}
	if got, err := inv.authenticate(raw); err != nil || got != p.snapshot {
		return zero, ErrRecoveryRequired
	}
	after, err := s.review(ctx, p)
	if err != nil || before != after || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return upgradeCurrentReply{Envelope: string(raw), Proofs: p.proofs}, nil
}

// Take ownership before consulting any store, issuer or signing callback.
func (s *rollbackSnapshotSigner) pinInputs(ctx context.Context) bool {
	r := &s.prior
	if s.fetchIssuer == nil || len(s.rows) == 0 || len(s.rows) > 1024 || r.observe == nil || r.scan == nil || s.observe == nil || s.scan == nil || !validHash(r.latest) || !r.independent(ctx) {
		return false
	}
	r.catalog = r.catalog.clonePins()
	r.issuer = slices.Clone(r.issuer)
	s.rows = slices.Clone(s.rows)
	return true
}

// The signed reply must already be durable under its digest. Both versions
// must remain readable while the independent custodian advances its pin.
// A lost reply can mean committed. Never compensate or retry the write.
func (s rollbackSnapshotSigner) promoteRollback(ctx context.Context, staged func(context.Context) (upgradeCurrentReply, error), current func(context.Context) (string, error), advance func(context.Context, string, string) error) (string, error) {
	if upgradeReviewExpired(ctx) || staged == nil || current == nil || advance == nil {
		return "", ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !s.pinInputs(ctx) {
		return "", ErrRecoveryRequired
	}
	previous := s.prior.latest
	pinned := func(want string) bool {
		if upgradeReviewExpired(ctx) {
			return false
		}
		got, err := current(ctx)
		return err == nil && got == want && !upgradeReviewExpired(ctx)
	}
	if !pinned(previous) {
		return "", ErrRecoveryRequired
	}
	next, before, err := s.reviewStaged(ctx, staged)
	if err != nil || next == previous || !pinned(previous) || advance(ctx, previous, next) != nil || !pinned(next) {
		return "", ErrRecoveryRequired
	}
	got, after, err := s.reviewStaged(ctx, staged)
	if err != nil || got != next || before != after || !pinned(next) {
		return "", ErrRecoveryRequired
	}
	return next, nil
}

func (s rollbackSnapshotSigner) reviewStaged(ctx context.Context, staged func(context.Context) (upgradeCurrentReply, error)) (string, rollbackWitnessEvidence, error) {
	var zero rollbackWitnessEvidence
	head, err := staged(ctx)
	if err != nil || upgradeReviewExpired(ctx) || head.Signature != nil || !head.bounded() || len(head.Proofs) == 0 {
		return "", zero, ErrRecoveryRequired
	}
	head.Proofs = slices.Clone(head.Proofs)
	catalog := s.prior.catalog
	inv := upgradeInventory{NodeID: catalog.NodeID, Witness: catalog.Witness, LatestSHA256: hash([]byte(head.Envelope))}
	snapshot, err := inv.authenticate([]byte(head.Envelope))
	if err != nil {
		return "", zero, ErrRecoveryRequired
	}
	evidence, err := s.review(ctx, rollbackSnapshotProposal{s.prior.latest, snapshot, head.Proofs})
	if err != nil {
		return "", zero, ErrRecoveryRequired
	}
	return head.digest(), evidence, nil
}
