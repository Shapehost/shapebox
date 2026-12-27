//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Compute only from the supervisor's original recovered history and
// independent locked review. Carry this digest outside the request alongside
// the selected plan and purpose. The custodian still pins the selector.
func pairedSupervisorDigest(state pairedRevalidation, review qualifiedPlanReview, responseKey, lockedReview [32]byte) ([32]byte, error) {
	_, record, err := encodePairedRecord(state.expected, state.candidate.inventory, state.approvals)
	if err != nil {
		return [32]byte{}, ErrConflict
	}
	return pairedApprovalDigest(state, review, responseKey, lockedReview, record)
}

func pairedApprovalDigest(state pairedRevalidation, review qualifiedPlanReview, responseKey, lockedReview, record [32]byte) ([32]byte, error) {
	h := pairedHistoryHandler{state: state, review: review, responseKey: responseKey}
	if !h.authorized() || !state.pins.valid() || !utf8.ValidString(state.pins.Scope.Schema) ||
		!reviewIdentity.MatchString(review.pin.Issuer) || !commandID.MatchString(review.pin.TicketID) ||
		review.pin.TTLSeconds < 60 || review.pin.TTLSeconds > 3600 || state.witness == [32]byte{} ||
		lockedReview == [32]byte{} || record == [32]byte{} {
		return [32]byte{}, ErrConflict
	}
	body, err := json.Marshal(struct {
		Pins                                       teardownExportPins
		Expected                                   teardownproof.PairedRevalidation
		Enrollment                                 teardownEnrollmentPin
		Client                                     teardownproof.QualifiedClient
		Witness, ResponseKey, LockedReview, Record [32]byte
	}{state.pins, state.expected, review.pin, review.client, state.witness, responseKey, lockedReview, record})
	if err != nil {
		return [32]byte{}, ErrConflict
	}
	return sha256.Sum256(append([]byte("shapebox/teardown-paired-supervisor/v1\x00"), body...)), nil
}

// Recompute from the held files, never from a second open of their paths.
// The custody pair is first read inside answer, so intact is required only
// at the signing boundary and on return.
func (r *pairedPlanIssuer) matchesApproval(approved [32]byte, authority teardownAssignmentAuthority, requirePair bool) bool {
	if r == nil || !pairedCustodyLive(r.opening) || !authority.validForRead() || approved == [32]byte{} ||
		r.request.client == nil || (r.request.purpose != teardownproof.QualifiedReview && r.request.purpose != teardownproof.QualifiedPreApply) {
		return false
	}
	pin, ok := r.files.enrollment()
	if !ok || !r.files.record.intact() {
		return false
	}
	a := r.files.anchor.pins
	if !a.exportLive(r.opening) || authority.Retained != a.Pins.Tip || !bytes.Equal(authority.Witness, a.Witness[:]) ||
		r.request.plan.ResponseKey != a.ResponseKey {
		return false
	}
	state := pairedRevalidation{pins: a.Pins, witness: a.Witness, expected: a.Expected}
	review := qualifiedPlanReview{pin: pin, client: *r.request.client}
	got, err := pairedApprovalDigest(state, review, a.ResponseKey, a.LockedReview, a.RecordPin)
	return err == nil && got == approved && (!requirePair || r.files.intact(state, a.ResponseKey))
}

func (r *pairedPlanIssuer) answerApproved(issuer, reader *Store, authority teardownAssignmentAuthority, sign teardownReviewSigner, approved [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
	var zero teardownproof.PairedRevalidation
	if r == nil || r.used.Swap(true) {
		return zero, nil, ErrConflict
	}
	if sign == nil || !r.matchesApproval(approved, authority, false) {

		return zero, nil, ErrConflict
	}
	guarded := func(ctx context.Context, message []byte) ([]byte, error) {
		if !r.matchesApproval(approved, authority, true) || !pairedCustodyLive(ctx) {
			return nil, ErrConflict
		}
		sig, err := sign(ctx, message)
		if err != nil || !r.matchesApproval(approved, authority, true) || !pairedCustodyLive(ctx) {
			return nil, ErrConflict
		}
		return sig, nil
	}
	got, sig, err := r.answerClaimed(issuer, reader, authority, guarded)
	if err != nil {
		return zero, nil, err
	}
	if !r.matchesApproval(approved, authority, true) {
		return zero, nil, ErrConflict
	}
	return got, sig, nil
}

// The enclosing one-shot HTTP exchange reserves the request and its nonce.
func (h *pairedChallengeHandler) issueApproved(ctx context.Context, raw []byte, state pairedRevalidation, review qualifiedPlanReview, responseKey, lockedReview [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
	var zero teardownproof.PairedRevalidation
	if h == nil || !pairedCustodyLive(h.opening) || !pairedCustodyLive(ctx) || h.local.Expected != state.expected ||
		h.local.Client != review.client || h.local.Plan.ResponseKey != responseKey {
		return zero, nil, ErrConflict
	}
	approved, err := pairedSupervisorDigest(state, review, responseKey, lockedReview)
	if err != nil {
		return zero, nil, ErrConflict
	}
	held, err := h.selection.openQualifiedChallenge(ctx, h.local, raw)
	if err != nil {
		return zero, nil, ErrConflict
	}
	defer held.close()
	got, sig, err := held.answerApproved(h.issuer, h.reader, h.authority, h.sign, approved)
	if err != nil || got != state.expected || !pairedCustodyLive(h.opening) || !pairedCustodyLive(ctx) ||
		!ed25519.Verify(responseKey[:], raw, sig) {
		return zero, nil, ErrConflict
	}
	return got, sig, nil
}
