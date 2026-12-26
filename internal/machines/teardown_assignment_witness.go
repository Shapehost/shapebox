package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"

	"github.com/shapehost/shapebox/internal/audit"
)

// Private offline responder for the assignmentHeadDomain challenge. Only the
// node ID and nonce come from the requester. The retained point and the source
// of authenticated, append-only snapshots must be provisioned independently
// of the database under review. Never derive the current tip from the rows.
// There is no live signer or automatic checkpoint advance.
type teardownAssignmentWitness struct {
	retained                      teardownAssignmentAnchor
	witness, inventory, execution [ed25519.PublicKeySize]byte
	observe                       func(context.Context) (teardownAssignmentAnchor, []audit.Row, error)
	sign                          func(context.Context, []byte) ([]byte, error)
}

// Check the entire supplied history against both independently pinned points.
// The verifier alone would accept a rewritten suffix with a matching new tip.
func (w teardownAssignmentWitness) checkedTip(ctx context.Context) (teardownAssignmentAnchor, error) {
	var zero teardownAssignmentAnchor
	pin := w.retained
	tip, rows, err := w.observe(ctx)
	if err != nil || assignmentReviewExpired(ctx) || tip.NodeID != pin.NodeID ||
		tip.InstallPlanSHA256 != pin.InstallPlanSHA256 || tip.GenerationSHA256 != pin.GenerationSHA256 ||
		pin.Seq < 1 || tip.Seq > audit.MaxAssignmentRows || tip.Seq < pin.Seq || tip.Seq != int64(len(rows)) || tip.Hash == [32]byte{} ||
		!bytes.Equal(rows[pin.Seq-1].RowHash, pin.Hash[:]) {
		return zero, ErrConflict
	}
	return verifyAssignmentHistory(ctx, tip, rows)
}

func verifyAssignmentHistory(ctx context.Context, tip teardownAssignmentAnchor, rows []audit.Row) (teardownAssignmentAnchor, error) {
	var zero teardownAssignmentAnchor
	v := audit.NewVerifier(1)
	for _, row := range rows {
		if assignmentReviewExpired(ctx) {
			return zero, ErrConflict
		}
		v.Add(row)
		if v.Failed() {
			return zero, ErrConflict
		}
	}
	if v.Finish(tip.Seq, tip.Hash[:]).Result != audit.ResultPassUnanchoredTail || assignmentReviewExpired(ctx) {
		return zero, ErrConflict
	}
	return tip, nil
}

// reply matches teardownAssignmentAuthority.Fetch. Check the signature against
// the provisioned witness key and repeat the independent read before returning
// any bytes. Neither a stale snapshot service nor replay is solved here.
func (w teardownAssignmentWitness) reply(ctx context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
	var zero teardownAssignmentAnchor
	pin := w.retained
	if ctx == nil || w.observe == nil || w.sign == nil || nonce == [32]byte{} ||
		!reviewIdentity.MatchString(node) || node != pin.NodeID || pin.Seq < 1 || pin.Seq > audit.MaxAssignmentRows || pin.Hash == [32]byte{} ||
		!commandHash.MatchString(pin.InstallPlanSHA256) || !commandHash.MatchString(pin.GenerationSHA256) ||
		w.witness == [32]byte{} || w.inventory == [32]byte{} || w.execution == [32]byte{} ||
		w.witness == w.inventory || w.witness == w.execution {
		return zero, nil, ErrConflict
	}
	if _, ok := ctx.Deadline(); !ok || assignmentReviewExpired(ctx) {
		return zero, nil, ErrConflict
	}
	tip, err := w.checkedTip(ctx)
	if err != nil {
		return zero, nil, ErrConflict
	}
	body, err := json.Marshal(tip)
	if err != nil || assignmentReviewExpired(ctx) {
		return zero, nil, ErrConflict
	}
	message := append([]byte(assignmentHeadDomain), nonce[:]...)
	message = append(message, body...)
	sig, err := w.sign(ctx, bytes.Clone(message))
	if err != nil || len(sig) != ed25519.SignatureSize || assignmentReviewExpired(ctx) {
		return zero, nil, ErrConflict
	}
	sig = bytes.Clone(sig)
	if !ed25519.Verify(w.witness[:], message, sig) || assignmentReviewExpired(ctx) {
		return zero, nil, ErrConflict
	}
	again, err := w.checkedTip(ctx)
	if err != nil || again != tip || assignmentReviewExpired(ctx) {
		return zero, nil, ErrConflict
	}
	return tip, sig, nil
}
