package machines

import (
	"bytes"
	"context"
	"crypto/sha256"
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

func (r pairedRevalidation) answer(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
	return r.answerObservation(ctx, issuer, reader, authority, source, key, sign, nonce, nil, nil)
}

// The supervisor retains the original commitment outside the node's
// scratch directory. The challenge cannot select or supply this source.
// An unavailable or changed commitment fences only the plan response.
type pairedPlanCustody func(context.Context) ([32]byte, error)

// The issuer compares all nine fields against the first locked review.
// The node must still verify the plan, request and graph locally.
func (r pairedRevalidation) answerPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, custody pairedPlanCustody) (teardownproof.PairedRevalidation, []byte, error) {
	return r.answerObservation(ctx, issuer, reader, authority, source, key, sign, nonce, &plan, custody)
}

// Compare the full witnessed history, export row and reconstructed bytes
// before and after signing. The signer is external to the SQL transactions.
// A reply attests one observation and never consumes or releases an export.
func (r pairedRevalidation) answerObservation(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan *teardownproof.PairedPlan, custody pairedPlanCustody) (teardownproof.PairedRevalidation, []byte, error) {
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
	var message []byte
	var commitment [32]byte
	if plan == nil {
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
		message, err = expected.PlanMessage(*plan, nonce)
	}
	if err != nil || !teardownExportLive(ctx, checked.issued, checked.expires, time.Now().Unix()) {
		return zero, nil, ErrConflict
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(checked.expires, 0))
	defer cancel()
	authority.Witness = bytes.Clone(authority.Witness)
	// Check custody around the witnessed SQL reads on each side of the
	// external signer. A changed challenge need not trigger a history scan.
	matches := func() bool {
		retained, err := custody(ctx)
		return err == nil && retained == commitment && ctx.Err() == nil
	}
	current := func() bool {
		head, err := issuer.checkPairedHandoff(ctx, reader, authority, source, checked, r.candidate.inventory.Body)
		return err == nil && head == expected.Successor
	}
	check := func() bool {
		if plan == nil {
			return current()
		}
		// Custody can block while the installation, history or either
		// administrator changes. Repeat the witnessed comparison after
		// the last read, both before signing and before returning.
		return matches() && current() && matches() && current()
	}
	sig, err := checked.signRevalidation(ctx, key, message, sign, check, time.Now)
	if err != nil {
		return zero, nil, err
	}
	return expected, sig, nil
}
