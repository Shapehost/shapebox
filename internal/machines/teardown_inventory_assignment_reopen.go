//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"
)

// Provision these selectors and the signer independently of the issuer.
// Current returns the latest digest retained at successful publication.
// Only the challenge nonce is supplied by the requester.
type assignmentCustodyRestart struct {
	AnchorPath      string
	Installation    teardownInstallationPins
	Challenge       string
	PlanSHA256, Key [32]byte
	Current         func(context.Context) ([32]byte, error)
	Scope           func(context.Context) (teardownReviewScope, error)
	Sign            teardownReviewSigner
}

func (r assignmentCustodyRestart) reply(ctx context.Context, nonce [32]byte) (assignmentCustodyProof, []byte, error) {
	var zero assignmentCustodyProof
	if !pairedCustodyLive(ctx) || nonce == [32]byte{} || !r.Installation.valid() || !commandHash.MatchString(r.Challenge) ||
		r.PlanSHA256 == [32]byte{} || r.Key == [32]byte{} || r.Current == nil || r.Scope == nil || r.Sign == nil {
		return zero, nil, ErrConflict
	}
	pin, err := r.Current(ctx)
	if err != nil || pin == [32]byte{} || !pairedCustodyLive(ctx) {
		return zero, nil, ErrConflict
	}
	file, err := openAssignmentAnchor(ctx, r.AnchorPath, pin)
	if err != nil {
		return zero, nil, ErrConflict
	}
	defer file.close()
	a := file.assignmentIssuerAnchor
	proof, err := a.custodyProof(r.Key)
	if err != nil || proof.Anchor != pin || proof.Installation != r.Installation || proof.Challenge != r.Challenge || proof.PlanSHA256 != r.PlanSHA256 {
		return zero, nil, ErrConflict
	}
	live := func() bool {
		return teardownExportLive(ctx, a.Expected.IssuedAt, a.Expected.ExpiresAt, time.Now().Unix())
	}
	current := func() bool {
		if !live() || !file.intact() {
			return false
		}
		got, err := r.Current(ctx)
		if err != nil || got != pin || !live() {
			return false
		}
		again, ok := file.readAnchor()
		return ok && again == a && live()
	}
	// Bracket each scope lookup with independent custody checks. Never
	// substitute the digest of the local anchor for an unavailable Current.
	observe := func() bool {
		if !current() {
			return false
		}
		scope, err := r.Scope(ctx)
		return err == nil && scope == a.Pins.Scope && current()
	}
	msg, err := proof.message(nonce, r.Key)
	if err != nil || !observe() {
		return zero, nil, ErrConflict
	}
	sig, err := r.Sign(ctx, bytes.Clone(msg))
	if err != nil || len(sig) != ed25519.SignatureSize || !live() {
		return zero, nil, ErrConflict
	}
	sig = bytes.Clone(sig)
	if !ed25519.Verify(r.Key[:], msg, sig) || !observe() {
		return zero, nil, ErrConflict
	}
	return proof, sig, nil
}
