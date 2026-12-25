package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Private ordinary and mixed review only. The caller pins the original
// two-admin approval, successor and response key independently of the reply.
// This challenge cannot replace the assignment witness or extend the lease.
type inventoryRevalidation struct {
	bound    *assignmentPlanRefresh
	expected teardownproof.Revalidation
	key      ed25519.PublicKey
	fetch    func(context.Context, [32]byte) (teardownproof.Revalidation, []byte, error)
}

// A reopened review has only the plan-specific callback. The commitment
// must come from custody independent of the candidate and response.
type assignmentPlanRefresh struct {
	preApply   bool
	plan       teardownproof.AssignmentPlan
	commitment [32]byte
	fetch      func(context.Context, [32]byte, teardownproof.AssignmentPlan) (teardownproof.Revalidation, []byte, error)
}

// Freeze the plan, callbacks and key before the first checkpoint read.
func (r *inventoryRevalidation) pinResponse(signature []byte, checkpoint string) bool {
	if !inventoryKeyPresent(r.key) {
		return false
	}
	r.key = bytes.Clone(r.key)
	if r.bound == nil {
		return r.fetch != nil
	}
	b := *r.bound
	if r.fetch != nil || b.fetch == nil || b.commitment == [32]byte{} ||
		b.plan.ResponseKey != [32]byte(r.key) || b.plan.Signature != sha256.Sum256(signature) ||
		hex.EncodeToString(b.plan.Checkpoint[:]) != checkpoint {
		return false
	}
	pin, err := r.expected.PlanCommitment(b.plan)
	if err != nil || pin != b.commitment {
		return false
	}
	r.bound = &b
	return true
}

// Authenticate a fresh observation before challenging the independent
// witness on each walk. The execution key remains local to the node.
func (r inventoryRevalidation) refresh(ctx context.Context, current inventoryAuthority, head teardownproof.AssignmentHead) (inventoryAuthority, error) {
	var zero inventoryAuthority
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
		current.OrdinaryAssignments != head || head != e.Successor || !bytes.Equal(current.PublicKey, e.InventoryKey[:]) ||
		current.Qualification.QualificationChallengeID != e.QualificationChallengeID ||
		current.Qualification.ExecutionPublicKey == base64.RawURLEncoding.EncodeToString(r.key) {
		return zero, errInventoryPreview
	}
	current.PublicKey = bytes.Clone(current.PublicKey)
	var nonce [32]byte
	rand.Read(nonce[:])
	fetch := r.fetch
	var message []byte
	var err error
	if r.bound != nil {
		b := *r.bound
		if b.preApply {
			message, err = e.PreApplyMessage(b.plan, nonce)
		} else {
			message, err = e.PlanMessage(b.plan, nonce)
		}
		fetch = func(ctx context.Context, nonce [32]byte) (teardownproof.Revalidation, []byte, error) {
			return b.fetch(ctx, nonce, b.plan)
		}
	} else {
		message, err = e.Message(nonce)
	}
	if err != nil || !currentTime() {
		return zero, errInventoryPreview
	}
	observed, signature, err := fetch(ctx, nonce)
	if err != nil || observed != e || !ed25519.Verify(r.key, message, signature) || !currentTime() {
		return zero, errInventoryPreview
	}
	return current, nil
}
