package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"slices"
	"time"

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
	dispatch                                 uint64
	historical, receipt, journal, generation string
	baseline                                 nodeHealthBaseline
	window                                   nodeJournalWindow
}

// The two scanners cover separate protected views: the retained predecessor
// and the complete successor. Signing never changes the current head.
type rollbackSnapshotSigner struct {
	issuerPrefix upgradeIssuerHead
	rows         []string
	fetchIssuer  func(context.Context, string, string, [32]byte) (upgradeIssuerHead, []byte, error)
	prior        upgradeCurrentResponder
	scan         upgradeScanner
	observe      func(context.Context) (rollbackWitnessEvidence, error)
}

func (e rollbackWitnessEvidence) matches(p rollbackSnapshotProposal, previous upgradeSnapshot) bool {
	if len(e.receipt) > 16<<10 || len(e.journal) > nodeJournalMaxBytes || e.historical != p.proofs[len(p.proofs)-1] || hash([]byte(e.receipt)) != p.snapshot.HeadSHA256 {
		return false
	}
	var receipt upgradegrant.RollbackReceipt
	var proof upgradeHistoricalProof
	if !canonicalUpgradeRecord(e.receipt, &receipt) || !receipt.Valid() || receipt.Binding.FromReceiptSHA256 != previous.HeadSHA256 ||
		receipt.Evidence.ToGenerationSHA256 != e.generation || decode([]byte(e.historical), &proof) != nil || proof.HeadReceiptSHA256 != previous.HeadSHA256 {
		return false
	}
	b, w := e.baseline, e.window
	raw := []byte(e.journal)
	return b.from <= e.dispatch && e.dispatch <= w.started && b.plan == receipt.Binding.PlanSHA256 && b.bootID == proof.Generation.BootID && w.bootID == b.bootID && w.cursor == b.cursor && w.from == b.from &&
		validHash(b.digest) && w.verifyLegacy(raw) == nil && anchorDigest(raw) == b.digest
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
	if err != nil || verifyUpgradeIssuerHistory(catalog.NodeID, install, trust, s.issuerPrefix, current, s.rows, history.used) != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return evidence, nil
}

// Verify again after the private signing operation. The custodian must
// still condition promotion on the retained predecessor and protect the
// ordered proofs with the new reply digest outside the observation store.
func (s rollbackSnapshotSigner) signRollback(ctx context.Context, p rollbackSnapshotProposal) (upgradeCurrentReply, error) {
	var zero upgradeCurrentReply
	r := &s.prior
	if s.fetchIssuer == nil || len(s.rows) == 0 || len(s.rows) > 1024 || upgradeReviewExpired(ctx) || r.observe == nil || r.scan == nil || r.sign == nil || s.observe == nil || s.scan == nil ||
		!validHash(r.latest) || p.previous != r.latest || !validHash(p.snapshot.HeadSHA256) || len(p.proofs) == 0 || !boundedUpgradeProofs(p.proofs) {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !r.independent(ctx) {
		return zero, ErrRecoveryRequired
	}
	r.catalog = r.catalog.clonePins()
	r.issuer = slices.Clone(r.issuer)
	s.rows = slices.Clone(s.rows)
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
