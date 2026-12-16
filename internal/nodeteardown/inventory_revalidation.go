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

// Private ordinary and mixed review only. The caller pins the original
// two-admin approval, successor and response key independently of the reply.
// This challenge cannot replace the assignment witness or extend the lease.
type inventoryRevalidation struct {
	expected teardownproof.Revalidation
	key      ed25519.PublicKey
	fetch    func(context.Context, [32]byte) (teardownproof.Revalidation, []byte, error)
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
	message, err := e.Message(nonce)
	if err != nil || !currentTime() {
		return zero, errInventoryPreview
	}
	observed, signature, err := r.fetch(ctx, nonce)
	if err != nil || observed != e || !ed25519.Verify(r.key, message, signature) || !currentTime() {
		return zero, errInventoryPreview
	}
	return current, nil
}
