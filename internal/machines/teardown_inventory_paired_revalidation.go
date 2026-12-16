package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Keep the approval material and verification pins inside the issuer.
// No ordinary assignment digest exists for this journal-only observation.
type pairedRevalidation struct {
	pins      teardownExportPins
	candidate teardownAssignmentReview
	approvals [2][]byte
	witness   [32]byte
	expected  teardownproof.PairedRevalidation
}

func (checked *approvedTeardownExport) pairedObservation(tip teardownAssignmentAnchor) teardownproof.PairedRevalidation {
	p := checked.pins
	return teardownproof.PairedRevalidation{
		Actor: p.Scope.Actor, SecondAdmin: p.SecondAdmin, NodeID: p.Scope.NodeID,
		InstallPlanSHA256: p.Scope.InstallPlanSHA256, GenerationSHA256: p.Scope.GenerationSHA256, Challenge: p.Scope.Challenge,
		ExportSHA256: checked.inventory, ApprovalSHA256: checked.approval, QualificationChallengeID: p.Scope.QualificationChallengeID,
		QualificationReceiptSHA256: checked.qualification, Snapshot: p.Scope.Snapshot, IssuedAt: checked.issued, ExpiresAt: checked.expires,
		InventoryKey: p.Scope.Key, Successor: tip,
	}
}

// Compare the full witnessed history, export row and reconstructed bytes
// before and after signing. The signer is external to the SQL transactions.
// A reply attests one observation and never consumes or releases an export.
func (r pairedRevalidation) answer(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
	var zero teardownproof.PairedRevalidation
	p, expected := r.pins, r.expected
	if ctx == nil || assignmentReviewExpired(ctx) || issuer == nil || issuer.db == nil || reader == nil || reader.db == nil || issuer.db == reader.db ||
		!p.valid() || !teardownRequesterMatches(ctx, p.Scope.Actor) || !authority.validForRead() || authority.Retained != p.Tip || [32]byte(authority.Witness) != r.witness ||
		source == nil || sign == nil || key == [32]byte{} || key == p.Scope.Key || key == r.witness || key == p.Keys[0] || key == p.Keys[1] ||
		r.candidate.head != (verifiedAssignmentHead{}) || expected.Successor.Seq != p.Tip.Seq+1 {
		return zero, nil, ErrConflict
	}
	checked, err := p.verify(r.candidate, r.approvals)
	if err != nil || checked.pairedObservation(expected.Successor) != expected {
		return zero, nil, ErrConflict
	}
	message, err := expected.Message(nonce)
	if err != nil || !pairedExportLive(ctx, checked.issued, checked.expires, time.Now().Unix()) {
		return zero, nil, ErrConflict
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(checked.expires, 0))
	defer cancel()
	authority.Witness = bytes.Clone(authority.Witness)
	check := func() bool {
		head, err := issuer.checkPairedHandoff(ctx, reader, authority, source, checked, r.candidate.inventory.Body)
		return err == nil && head == expected.Successor
	}
	if !check() {
		return zero, nil, ErrConflict
	}
	sig, err := sign(ctx, bytes.Clone(message))
	if err != nil || len(sig) != ed25519.SignatureSize || !pairedExportLive(ctx, checked.issued, checked.expires, time.Now().Unix()) {
		return zero, nil, ErrConflict
	}
	sig = bytes.Clone(sig)
	if !ed25519.Verify(key[:], message, sig) || !check() {
		return zero, nil, ErrConflict
	}
	return expected, sig, nil
}
