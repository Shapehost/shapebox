package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Retained only inside the issuer. The node cannot submit a candidate,
// choose an audit tip, supply approvals or select the signing key.
type teardownRevalidation struct {
	pins      teardownExportPins
	candidate teardownAssignmentReview
	approvals [2][]byte
	witness   [32]byte
	expected  teardownproof.Revalidation
}

func (checked *approvedTeardownExport) observation(head verifiedAssignmentHead) teardownproof.Revalidation {
	p := checked.pins
	return teardownproof.Revalidation{
		Actor: p.Scope.Actor, SecondAdmin: p.SecondAdmin, NodeID: p.Scope.NodeID,
		InstallPlanSHA256: p.Scope.InstallPlanSHA256, GenerationSHA256: p.Scope.GenerationSHA256, Challenge: p.Scope.Challenge,
		ExportSHA256: checked.inventory, ApprovalSHA256: checked.approval, QualificationChallengeID: p.Scope.QualificationChallengeID,
		QualificationReceiptSHA256: checked.qualification, Snapshot: p.Scope.Snapshot, IssuedAt: checked.issued, ExpiresAt: checked.expires,
		InventoryKey: p.Scope.Key, Successor: head,
	}
}

func (r teardownRevalidation) answer(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte) (teardownproof.Revalidation, []byte, error) {
	var zero teardownproof.Revalidation
	p, expected := r.pins, r.expected
	if ctx == nil || assignmentReviewExpired(ctx) || issuer == nil || issuer.db == nil || reader == nil || reader.db == nil || issuer.db == reader.db ||
		!authority.validForRead() || authority.Retained != p.Tip || [32]byte(authority.Witness) != r.witness || source == nil || sign == nil ||
		key == [32]byte{} || key == p.Scope.Key || key == r.witness || key == p.Keys[0] || key == p.Keys[1] {
		return zero, nil, ErrConflict
	}
	checked, err := p.verify(r.candidate, r.approvals)
	if err != nil || checked.observation(expected.Successor) != expected {
		return zero, nil, ErrConflict
	}
	message, err := expected.Message(nonce)
	if err != nil || time.Now().Unix() < expected.IssuedAt || time.Now().Unix() >= expected.ExpiresAt {
		return zero, nil, ErrConflict
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(expected.ExpiresAt, 0))
	defer cancel()
	authority.Witness = bytes.Clone(authority.Witness)
	// The candidate and signatures were cloned at signing and release. Their
	// private copies never leave this reviewer, including during callbacks.
	check := func() bool {
		head, err := reader.reviewTeardownExportSuccessor(ctx, authority, p, r.candidate, r.approvals, source)
		if err != nil || head != expected.Successor || assignmentReviewExpired(ctx) {
			return false
		}
		body, err := issuer.teardownInventoryBody(ctx, p.Scope, head, expected.IssuedAt, expected.ExpiresAt, checked)
		return err == nil && bytes.Equal(body, r.candidate.inventory.Body) && !assignmentReviewExpired(ctx)
	}
	if !check() {
		return zero, nil, ErrConflict
	}
	sig, err := sign(ctx, bytes.Clone(message))
	if err != nil || len(sig) != ed25519.SignatureSize || assignmentReviewExpired(ctx) {
		return zero, nil, ErrConflict
	}
	sig = bytes.Clone(sig)
	if !ed25519.Verify(key[:], message, sig) || !check() {
		return zero, nil, ErrConflict
	}
	return expected, sig, nil
}
