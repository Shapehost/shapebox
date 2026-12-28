package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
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

// Recovery requires the original issuer-held material and independently
// retained pins. Neither the node nor the disclosure log supplies them.
// Reconstruct only a live observation. A subsequent plan challenge still
// has to pass custody and both fresh history checks on each side of signing.
func (issuer *Store) recoverPairedRevalidation(ctx context.Context, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, pins teardownExportPins, witness [32]byte, expected teardownproof.PairedRevalidation, inventory teardownSignedReview, approvals [2][]byte) (*pairedRevalidation, error) {
	if len(inventory.Body) > 4<<20 || len(inventory.Signature) != ed25519.SignatureSize ||
		len(approvals[0]) != ed25519.SignatureSize || len(approvals[1]) != ed25519.SignatureSize {
		return nil, ErrConflict
	}
	state := &pairedRevalidation{
		pins: pins, witness: witness, expected: expected,
		candidate: teardownAssignmentReview{inventory: teardownSignedReview{
			Body: bytes.Clone(inventory.Body), Signature: bytes.Clone(inventory.Signature),
		}},
		approvals: [2][]byte{bytes.Clone(approvals[0]), bytes.Clone(approvals[1])},
	}
	checked, err := state.verify(ctx, issuer, reader, authority, source)
	if err != nil || !teardownExportLive(ctx, checked.issued, checked.expires, time.Now().Unix()) {
		return nil, ErrConflict
	}
	var claims teardownproof.Claims
	if json.Unmarshal(state.candidate.inventory.Body, &claims) != nil || claims.Paired == nil {
		return nil, ErrConflict
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(checked.expires, 0))
	defer cancel()
	authority.Witness = bytes.Clone(authority.Witness)
	head, err := issuer.checkPairedHandoff(ctx, reader, authority, source, checked, state.candidate.inventory.Body)
	if err != nil || head != expected.Successor {
		return nil, ErrConflict
	}
	return state, nil
}

func (r pairedRevalidation) verify(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource) (*approvedTeardownExport, error) {
	p, expected := r.pins, r.expected
	if ctx == nil || assignmentReviewExpired(ctx) || issuer == nil || issuer.db == nil || reader == nil || reader.db == nil || issuer.db == reader.db ||
		!p.valid() || !teardownRequesterMatches(ctx, p.Scope.Actor) || !authority.validForRead() || authority.Retained != p.Tip || [32]byte(authority.Witness) != r.witness ||
		source == nil || r.witness == p.Scope.Key || r.witness == p.Keys[0] || r.witness == p.Keys[1] ||
		r.candidate.head != (verifiedAssignmentHead{}) || expected.Successor.Seq != p.Tip.Seq+1 {
		return nil, ErrConflict
	}
	checked, err := p.verify(r.candidate, r.approvals)
	if err != nil || checked.pairedObservation(expected.Successor) != expected {
		return nil, ErrConflict
	}
	return checked, nil
}

func (r pairedRevalidation) answer(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
	return r.answerObservation(ctx, issuer, reader, authority, source, key, sign, nonce, nil, nil, nil, false)
}

// The supervisor retains the original commitment outside the node's
// scratch directory. The challenge cannot select or supply this source.
// An unavailable or changed commitment fences only the plan response.
type pairedPlanCustody func(context.Context) ([32]byte, error)

// The issuer compares all nine fields against the first locked review.
// The node must still verify the plan, request and graph locally.
func (r pairedRevalidation) answerPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, custody pairedPlanCustody) (teardownproof.PairedRevalidation, []byte, error) {
	return r.answerObservation(ctx, issuer, reader, authority, source, key, sign, nonce, &plan, custody, nil, false)
}

// These inputs must come from the original installation review and a
// separate locked client observation. A qualified challenge never falls
// back to the initial-enrollment signing domain.
type qualifiedPlanReview struct {
	pin    teardownEnrollmentPin
	client teardownproof.QualifiedClient
}

func (r pairedRevalidation) answerQualifiedPlan(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, custody pairedPlanCustody, review qualifiedPlanReview) (teardownproof.PairedRevalidation, []byte, error) {
	return r.answerObservation(ctx, issuer, reader, authority, source, key, sign, nonce, &plan, custody, &review, false)
}

// This separate observation answers only the final pre-apply challenge.
// It neither authorizes mutation nor changes the retained commitment.
func (r pairedRevalidation) answerQualifiedPreApply(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan teardownproof.PairedPlan, custody pairedPlanCustody, review qualifiedPlanReview) (teardownproof.PairedRevalidation, []byte, error) {
	return r.answerObservation(ctx, issuer, reader, authority, source, key, sign, nonce, &plan, custody, &review, true)
}

// Compare the full witnessed history, export row and reconstructed bytes
// before and after signing. The signer is external to the SQL transactions.
// A reply attests one observation and never consumes or releases an export.
func (r pairedRevalidation) answerObservation(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan *teardownproof.PairedPlan, custody pairedPlanCustody, qualified *qualifiedPlanReview, preApply bool) (teardownproof.PairedRevalidation, []byte, error) {
	return r.answerChecked(ctx, issuer, reader, authority, source, key, sign, nonce, plan, custody, qualified, preApply, nil)
}

func (r pairedRevalidation) validResponseKey(key [32]byte) bool {
	p := r.pins
	return key != [32]byte{} && key != p.Scope.Key && key != r.witness && key != p.Keys[0] && key != p.Keys[1]
}

// A separate history authorization checks the settled client in both
// issuer snapshots without changing the bytes of a history response.
// It cannot substitute for plan custody or a qualified challenge.
func (r pairedRevalidation) answerChecked(ctx context.Context, issuer, reader *Store, authority teardownAssignmentAuthority, source teardownReviewSource, key [32]byte, sign teardownReviewSigner, nonce [32]byte, plan *teardownproof.PairedPlan, custody pairedPlanCustody, qualified *qualifiedPlanReview, preApply bool, history *qualifiedPlanReview) (teardownproof.PairedRevalidation, []byte, error) {
	var zero teardownproof.PairedRevalidation
	p, expected := r.pins, r.expected
	if preApply && (plan == nil || qualified == nil) {
		return zero, nil, ErrConflict
	}
	if history != nil && (plan != nil || custody != nil || qualified != nil || preApply) {
		return zero, nil, ErrConflict
	}
	if sign == nil || !r.validResponseKey(key) {
		return zero, nil, ErrConflict
	}
	checked, err := r.verify(ctx, issuer, reader, authority, source)
	if err != nil {
		return zero, nil, err
	}
	var message []byte
	var commitment [32]byte
	if plan == nil {
		if qualified != nil {
			return zero, nil, ErrConflict
		}
		checked.qualified = history
		message, err = expected.Message(nonce)
	} else {
		install := p.Scope.Installation
		if custody == nil || plan.ResponseKey != key || plan.Signature != sha256.Sum256(r.candidate.inventory.Signature) ||
			plan.PlanFile != install.PlanFile || plan.Intent != install.Intent || plan.Complete != install.Complete || plan.DataIdentity != install.DataIdentity {
			return zero, nil, ErrConflict
		}
		if qualified != nil {
			checked.qualified = qualified
			commitment, err = expected.QualifiedPlanCommitment(*plan, qualified.client)
		} else {
			commitment, err = expected.PlanCommitment(*plan)
		}
		if err != nil || commitment == [32]byte{} {
			return zero, nil, ErrConflict
		}
		if preApply {
			message, err = expected.QualifiedPreApplyMessage(*plan, qualified.client, nonce)
		} else if qualified != nil {
			message, err = expected.QualifiedPlanMessage(*plan, qualified.client, nonce)
		} else {
			message, err = expected.PlanMessage(*plan, nonce)
		}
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
