package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

type qualifiedPlanFetch func(context.Context, teardownproof.QualifiedPurpose, [32]byte, teardownproof.PairedPlan, teardownproof.QualifiedClient) (teardownproof.PairedRevalidation, []byte, error)

// The transport must honor the review deadline and bound its read to one
// detached signature, rejecting trailing bytes. It supplies no authority
// fields or verification key.
type pairedRoundTrip func(context.Context, []byte) ([]byte, error)

// The caller independently pins the witnessed export and response key.
// Keep a separate verification copy even if the caller or review reuses
// its key buffer. The outer review still verifies each fresh observation.
func newPairedExchange(expected teardownproof.PairedRevalidation, key ed25519.PublicKey, qualification func(context.Context) (inventoryQualification, error), exchange pairedRoundTrip) (inventoryReview, qualifiedPlanFetch, error) {
	if qualification == nil || exchange == nil || !inventoryKeyPresent(key) || bytes.Equal(key, expected.InventoryKey[:]) {
		return inventoryReview{}, nil, errInventoryPreview
	}
	pin := [ed25519.PublicKeySize]byte(key)
	window := pairedInventoryRevalidation{expected: expected}
	request := func(ctx context.Context, challenge teardownproof.PairedChallenge, nonce [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
		var zero teardownproof.PairedRevalidation
		message, err := challenge.Encode(nonce)
		if err != nil || len(message) > teardownproof.MaxPairedChallengeBytes || !window.liveAt(ctx, time.Now()) {
			return zero, nil, errInventoryPreview
		}
		reply, err := exchange(ctx, bytes.Clone(message))
		if err != nil || len(reply) != ed25519.SignatureSize || !window.liveAt(ctx, time.Now()) {
			return zero, nil, errInventoryPreview
		}
		signature := bytes.Clone(reply)
		if !ed25519.Verify(pin[:], message, signature) || !window.liveAt(ctx, time.Now()) {
			return zero, nil, errInventoryPreview
		}
		return expected, signature, nil
	}
	refresh := &pairedInventoryRevalidation{expected: expected, key: bytes.Clone(pin[:])}
	refresh.fetch = func(ctx context.Context, nonce [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
		return request(ctx, teardownproof.PairedChallenge{Expected: expected}, nonce)
	}
	fetch := func(ctx context.Context, purpose teardownproof.QualifiedPurpose, nonce [32]byte, plan teardownproof.PairedPlan, client teardownproof.QualifiedClient) (teardownproof.PairedRevalidation, []byte, error) {
		if purpose == "" || plan.ResponseKey != pin {
			return teardownproof.PairedRevalidation{}, nil, errInventoryPreview
		}
		return request(ctx, teardownproof.PairedChallenge{Expected: expected, Purpose: purpose, Plan: plan, Client: client}, nonce)
	}
	return inventoryReview{pairedQualification: qualification, pairedRefresh: refresh}, fetch, nil
}
