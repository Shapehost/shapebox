package machines

import (
	"context"
	"crypto/ed25519"
	"time"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

// The operator must independently retain the approved receipt and the
// inclusive generation floor across restores. Advance the floor before
// restoring, then require a new assignment, binding and verified receipt.
// Neither value may come from the challenger.
func (r customerDNSReview) answerCustomerApproval(ctx context.Context, receipt [32]byte, invalidThrough int64, nonce [32]byte, sign func(context.Context, []byte) ([]byte, error)) (customerApproval, []byte, error) {
	var zero customerApproval
	if ctx == nil || ctx.Err() != nil || sign == nil || !r.current() {
		return zero, nil, ErrConflict
	}
	set := r.set
	a, b := set.assignment, set.binding
	reg, err := previeworigin.CustomerRegistration(a.Dashboard, a.Shared, set.origin)
	if err != nil || !a.matches(set.installation, a.Dashboard, a.Shared, set.project, set.origin, reg, b.Generation) || !time.Now().Before(a.Expires) {
		return zero, nil, ErrConflict
	}
	d := customerApproval{Installation: set.installation, Assignment: a.commitment(b.BindingID), Receipt: receipt, Project: set.project, BindingID: b.BindingID, Generation: b.Generation, InvalidThrough: invalidThrough}
	msg, err := d.message(nonce)
	if err != nil || ctx.Err() != nil || !r.current() {
		return zero, nil, ErrConflict
	}
	sig, err := sign(ctx, msg)
	// Do not block withdrawal on signing. A replacement publication,
	// including an identical reload, invalidates the in-flight response.
	if err != nil || len(sig) != ed25519.SignatureSize || !r.acquire() {
		return zero, nil, ErrConflict
	}
	defer r.release()
	if ctx.Err() != nil || !time.Now().Before(a.Expires) {
		return zero, nil, ErrConflict
	}
	return d, sig, nil
}
