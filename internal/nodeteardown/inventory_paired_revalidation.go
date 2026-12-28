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
	qualified *teardownproof.QualifiedClient
	preApply  bool
	expected  teardownproof.PairedRevalidation
	key       ed25519.PublicKey
	fetch     func(context.Context, [32]byte) (teardownproof.PairedRevalidation, []byte, error)
}

// A context deadline may shorten the signed window but never extend it.
// Check both clocks again after local work, including plan serialization.
func (r pairedInventoryRevalidation) liveAt(ctx context.Context, now time.Time) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	deadline, ok := ctx.Deadline()
	return ok && now.Before(deadline) && !deadline.After(time.Unix(r.expected.ExpiresAt, 0)) &&
		now.Unix() >= r.expected.IssuedAt && now.Unix() < r.expected.ExpiresAt
}

// Challenge the independent response signer before each graph walk.
// A fresh reply confirms the original window and cannot extend it.
func (r pairedInventoryRevalidation) refresh(ctx context.Context, current inventoryAuthority) (inventoryAuthority, error) {
	return r.refreshBound(ctx, current, nil)
}

func (r pairedInventoryRevalidation) refreshBound(ctx context.Context, current inventoryAuthority, plan *teardownproof.PairedPlan) (inventoryAuthority, error) {
	e := r.expected
	if !current.PlatformAdmin || current.Disabled || !current.independentKeys() ||
		current.Actor != e.Actor || current.NodeID != e.NodeID || current.InstallPlanSHA256 != e.InstallPlanSHA256 ||
		current.Snapshot != e.Snapshot || current.Challenge != e.Challenge || current.ExportSHA256 != e.ExportSHA256 ||
		current.OrdinaryAssignments != (teardownproof.AssignmentHead{}) || !bytes.Equal(current.PublicKey, e.InventoryKey[:]) {
		return inventoryAuthority{}, errInventoryPreview
	}
	return r.observe(ctx, current.Qualification, plan)
}

// The issuer signs only after checking both active administrators and the
// exact witnessed successor. The execution key comes from separate custody.
func (r pairedInventoryRevalidation) observe(ctx context.Context, q inventoryQualification, plan *teardownproof.PairedPlan) (inventoryAuthority, error) {
	var zero inventoryAuthority
	e := r.expected
	if !r.liveAt(ctx, time.Now()) || !inventoryKeyPresent(r.key) || r.fetch == nil || r.preApply && (plan == nil || r.qualified == nil) ||
		!q.valid() || q.QualificationChallengeID != e.QualificationChallengeID || bytes.Equal(r.key, e.InventoryKey[:]) ||
		q.ExecutionPublicKey == base64.RawURLEncoding.EncodeToString(r.key) || q.ExecutionPublicKey == base64.RawURLEncoding.EncodeToString(e.InventoryKey[:]) {
		return zero, errInventoryPreview
	}
	r.key = bytes.Clone(r.key)
	var nonce [32]byte
	rand.Read(nonce[:])
	var message []byte
	var err error
	if plan == nil {
		if r.qualified != nil {
			return zero, errInventoryPreview
		}
		message, err = e.Message(nonce)
	} else {
		if plan.ResponseKey != [32]byte(r.key) {
			return zero, errInventoryPreview
		}
		if r.preApply {
			message, err = e.QualifiedPreApplyMessage(*plan, *r.qualified, nonce)
		} else if r.qualified != nil {
			message, err = e.QualifiedPlanMessage(*plan, *r.qualified, nonce)
		} else {
			message, err = e.PlanMessage(*plan, nonce)
		}
	}
	if err != nil || !r.liveAt(ctx, time.Now()) {
		return zero, errInventoryPreview
	}
	observed, signature, err := r.fetch(ctx, nonce)
	if err != nil || observed != e || !ed25519.Verify(r.key, message, signature) || !r.liveAt(ctx, time.Now()) {
		return zero, errInventoryPreview
	}
	return inventoryAuthority{
		Actor: observed.Actor, PlatformAdmin: true, NodeID: observed.NodeID, InstallPlanSHA256: observed.InstallPlanSHA256,
		Snapshot: observed.Snapshot, Challenge: observed.Challenge, ExportSHA256: observed.ExportSHA256,
		PublicKey: bytes.Clone(observed.InventoryKey[:]), Qualification: q,
	}, nil
}
