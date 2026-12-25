package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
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
	return r.answerObservation(ctx, issuer, reader, authority, source, key, sign, nonce, nil, nil, false)
}

// The commitment must come from the independent custodian of the first
// locked review. A node-supplied digest is not a trusted custody source.
type assignmentPlanCustody func(context.Context) ([32]byte, error)

func (r teardownRevalidation) answerPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.AssignmentPlan, custody assignmentPlanCustody) (teardownproof.Revalidation, []byte, error) {
	return r.answerObservation(ctx, issuer, reader, authority, source, key, sign, nonce, &plan, custody, false)
}

func (r teardownRevalidation) answerPreApply(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.AssignmentPlan, custody assignmentPlanCustody) (teardownproof.Revalidation, []byte, error) {
	return r.answerObservation(ctx, issuer, reader, authority, source, key, sign, nonce, &plan, custody, true)
}

func (r teardownRevalidation) answerObservation(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan *teardownproof.AssignmentPlan, custody assignmentPlanCustody, preApply bool) (teardownproof.Revalidation, []byte, error) {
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
	var message []byte
	var commitment [32]byte
	if plan == nil {
		if preApply {
			return zero, nil, ErrConflict
		}
		message, err = expected.Message(nonce)
	} else {
		install := p.Scope.Installation
		if custody == nil || plan.ResponseKey != key || plan.Signature != sha256.Sum256(r.candidate.inventory.Signature) ||
			plan.PlanFile != install.PlanFile || plan.Intent != install.Intent || plan.Complete != install.Complete || plan.DataIdentity != install.DataIdentity {
			return zero, nil, ErrConflict
		}
		commitment, err = expected.PlanCommitment(*plan)
		if err != nil || commitment == [32]byte{} {
			return zero, nil, ErrConflict
		}
		if preApply {
			message, err = expected.PreApplyMessage(*plan, nonce)
		} else {
			message, err = expected.PlanMessage(*plan, nonce)
		}
	}
	if err != nil || !teardownExportLive(ctx, checked.issued, checked.expires, time.Now().Unix()) {
		return zero, nil, ErrConflict
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(expected.ExpiresAt, 0))
	defer cancel()
	authority.Witness = bytes.Clone(authority.Witness)
	// The candidate and signatures were cloned at signing and release. Their
	// private copies never leave this reviewer, including during callbacks.
	current := func() bool {
		head, err := reader.reviewTeardownExportSuccessor(ctx, authority, p, r.candidate, r.approvals, source)
		if err != nil || head != expected.Successor || assignmentReviewExpired(ctx) {
			return false
		}
		body, err := issuer.teardownInventoryBody(ctx, p.Scope, head, expected.IssuedAt, expected.ExpiresAt, checked)
		return err == nil && bytes.Equal(body, r.candidate.inventory.Body) && !assignmentReviewExpired(ctx)
	}
	check := current
	if plan != nil {
		matches := func() bool {
			retained, err := custody(ctx)
			return err == nil && retained == commitment && !assignmentReviewExpired(ctx)
		}
		// Custody and signing can block. Repeat the witnessed comparison
		// after each custody read on both sides of the external signer.
		check = func() bool { return matches() && current() && matches() && current() }
	}
	sig, err := checked.signRevalidation(ctx, key, message, sign, check, time.Now)
	if err != nil {
		return zero, nil, err
	}
	return expected, sig, nil
}

// Both response formats have the same lifetime. A shorter parent deadline
// can use monotonic time even when wall time moves outside the signed window.
func (a *approvedTeardownExport) signRevalidation(ctx context.Context, key [32]byte, message []byte, sign teardownReviewSigner, check func() bool, clock func() time.Time) ([]byte, error) {
	live := func() bool { return teardownExportLive(ctx, a.issued, a.expires, clock().Unix()) }
	if !live() || !check() || !live() {
		return nil, ErrConflict
	}
	sig, err := sign(ctx, bytes.Clone(message))
	if err != nil || len(sig) != ed25519.SignatureSize || !live() {
		return nil, ErrConflict
	}
	sig = bytes.Clone(sig)
	if !ed25519.Verify(key[:], message, sig) || !check() || !live() {
		return nil, ErrConflict
	}
	return sig, nil
}
