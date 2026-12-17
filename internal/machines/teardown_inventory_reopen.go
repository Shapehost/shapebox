//go:build unix

package machines

import (
	"context"
	"time"
)

// Provision this per installation, independently of the reviewer and the
// files being reopened. Current reads the operator's latest selector digest.
// The signer retains its key separately. Only the nonce comes from the caller.
type qualifiedCustodyRestart struct {
	SelectorPath, AnchorPath string
	Installation             teardownInstallationPins
	Challenge                string
	Key                      [32]byte
	Current                  func(context.Context) ([32]byte, error)
	Scope                    func(context.Context) (teardownReviewScope, error)
	Sign                     teardownReviewSigner
}

// Reopen both records for one challenge. Never enroll from disk or replace
// missing operator state with a digest derived from the supplied files.
func (r qualifiedCustodyRestart) reply(ctx context.Context, nonce [32]byte) (pairedCustodyProof, []byte, error) {
	var zero pairedCustodyProof
	if !pairedCustodyLive(ctx) || nonce == [32]byte{} || !r.Installation.valid() || !commandHash.MatchString(r.Challenge) || r.Key == [32]byte{} || r.Current == nil || r.Scope == nil || r.Sign == nil {
		return zero, nil, ErrConflict
	}
	digest, err := r.Current(ctx)
	if err != nil || digest == [32]byte{} || !pairedCustodyLive(ctx) {
		return zero, nil, ErrConflict
	}
	file, err := openQualifiedSelector(ctx, r.SelectorPath, digest)
	if err != nil {
		return zero, nil, ErrConflict
	}
	defer file.close()
	selector := file.selector
	if selector.Key != r.Key || selector.Installation != r.Installation || selector.Challenge != r.Challenge {
		return zero, nil, ErrConflict
	}
	anchor, err := openPairedAnchor(ctx, r.AnchorPath, selector.Anchor)
	if err != nil {
		return zero, nil, ErrConflict
	}
	defer anchor.close()
	if !selector.matches(anchor.pins) {
		return zero, nil, ErrConflict
	}
	intact := func(ctx context.Context) bool {
		export := anchor.pins.Expected
		return file.intact() && anchor.intact() && teardownExportLive(ctx, export.IssuedAt, export.ExpiresAt, time.Now().Unix())
	}
	current := func(ctx context.Context) bool {
		if !intact(ctx) {
			return false
		}
		latest, err := r.Current(ctx)
		return err == nil && latest == digest && intact(ctx)
	}
	// The paired responder observes on both sides of signing and verifies
	// the signature against the independently configured public key.
	c := pairedCustodian{Key: r.Key, Sign: r.Sign, Observe: func(ctx context.Context) (pairedIssuerAnchor, teardownReviewScope, error) {
		if !current(ctx) {
			return pairedIssuerAnchor{}, teardownReviewScope{}, ErrConflict
		}
		scope, err := r.Scope(ctx)
		if err != nil || scope != anchor.pins.Pins.Scope || !current(ctx) {
			return pairedIssuerAnchor{}, teardownReviewScope{}, ErrConflict
		}
		return anchor.pins, scope, nil
	}}
	proof, sig, err := c.reply(ctx, nonce)
	if err != nil || !intact(ctx) {
		return zero, nil, ErrConflict
	}
	return proof, sig, nil
}
