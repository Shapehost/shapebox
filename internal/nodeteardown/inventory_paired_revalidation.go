package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Paired-only review pins the witnessed audit successor directly. No
// assignment head or assignment digest exists for this owner set.
type pairedInventoryRevalidation struct {
	expected teardownproof.PairedRevalidation
	key      ed25519.PublicKey
	fetch    func(context.Context, [32]byte) (teardownproof.PairedRevalidation, []byte, error)
}

// Challenge the independent response signer before each graph walk.
// A fresh reply confirms the original window and cannot extend it.
func (r pairedInventoryRevalidation) refresh(ctx context.Context, current inventoryAuthority) (inventoryAuthority, error) {
	return r.refreshBound(ctx, current, nil)
}

func (r pairedInventoryRevalidation) refreshBound(ctx context.Context, current inventoryAuthority, plan *teardownproof.PairedPlan) (inventoryAuthority, error) {
	var zero inventoryAuthority
	if ctx == nil || !inventoryKeyPresent(r.key) || r.fetch == nil {
		return zero, errInventoryPreview
	}
	r.key = bytes.Clone(r.key)
	e := r.expected
	deadline, ok := ctx.Deadline()
	currentTime := func() bool {
		now := time.Now()
		return ctx.Err() == nil && now.Before(deadline) && now.Unix() >= e.IssuedAt && now.Unix() < e.ExpiresAt
	}
	if !ok || !currentTime() || deadline.After(time.Unix(e.ExpiresAt, 0)) ||
		!current.PlatformAdmin || current.Disabled || !current.independentKeys() ||
		current.Actor != e.Actor || current.NodeID != e.NodeID || current.InstallPlanSHA256 != e.InstallPlanSHA256 ||
		current.Snapshot != e.Snapshot || current.Challenge != e.Challenge || current.ExportSHA256 != e.ExportSHA256 ||
		current.OrdinaryAssignments != (teardownproof.AssignmentHead{}) || !bytes.Equal(current.PublicKey, e.InventoryKey[:]) ||
		current.Qualification.QualificationChallengeID != e.QualificationChallengeID ||
		current.Qualification.ExecutionPublicKey == base64.RawURLEncoding.EncodeToString(r.key) {
		return zero, errInventoryPreview
	}
	current.PublicKey = bytes.Clone(current.PublicKey)
	var nonce [32]byte
	rand.Read(nonce[:])
	var message []byte
	var err error
	if plan == nil {
		message, err = e.Message(nonce)
	} else {
		if plan.ResponseKey != [32]byte(r.key) {
			return zero, errInventoryPreview
		}
		message, err = e.PlanMessage(*plan, nonce)
	}
	if err != nil || !currentTime() {
		return zero, errInventoryPreview
	}
	observed, signature, err := r.fetch(ctx, nonce)
	if err != nil || observed != e || !ed25519.Verify(r.key, message, signature) || !currentTime() {
		return zero, errInventoryPreview
	}
	return current, nil
}
