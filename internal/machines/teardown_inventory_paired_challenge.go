package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"time"
)

const pairedCustodyDomain = "shapebox/teardown-paired-custody/v1\x00"

// The responder must receive this key and selector independently of both
// the request and all four local files. Only a fresh nonce goes to Fetch.
type pairedCustodyAuthority struct {
	Key          [ed25519.PublicKeySize]byte
	Installation teardownInstallationPins
	Challenge    string
	Fetch        func(context.Context, [32]byte) (pairedCustodyProof, []byte, error)
}

type pairedCustodyProof struct {
	Anchor, Scope [32]byte
	Installation  teardownInstallationPins
	Challenge     string
}

// Observe reads the independently retained anchor and the current scope.
// There is no provision here for enrolling a new anchor or replacing one
// from the files being reviewed.
type pairedCustodian struct {
	Key     [ed25519.PublicKeySize]byte
	Observe func(context.Context) (pairedIssuerAnchor, teardownReviewScope, error)
	Sign    teardownReviewSigner
}

func pairedCustodyLive(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	_, bounded := ctx.Deadline()
	return bounded && !assignmentReviewExpired(ctx)
}

func (a pairedIssuerAnchor) custodyProof(key [32]byte) (pairedCustodyProof, error) {
	p := a.Pins
	if key == [32]byte{} || key == p.Scope.Key || key == p.Keys[0] || key == p.Keys[1] ||
		key == a.Witness || key == a.ResponseKey {
		return pairedCustodyProof{}, ErrConflict
	}
	_, pin, err := a.encode()
	if err != nil {
		return pairedCustodyProof{}, ErrConflict
	}
	raw, err := json.Marshal(p.Scope)
	if err != nil {
		return pairedCustodyProof{}, ErrConflict
	}
	return pairedCustodyProof{pin, sha256.Sum256(raw), p.Scope.Installation, p.Scope.Challenge}, nil
}

// Check the complete canonical file, scope and role keys before opening
// reviewer connections. An authenticated digest alone cannot check roles.
func (p pairedCustodyProof) matches(a pairedIssuerAnchor, key [32]byte) bool {
	want, err := a.custodyProof(key)
	return err == nil && p == want
}

func (p pairedCustodyProof) message(nonce, key [32]byte) ([]byte, error) {
	if nonce == [32]byte{} || key == [32]byte{} || p.Anchor == [32]byte{} || p.Scope == [32]byte{} ||
		!p.Installation.valid() || !commandHash.MatchString(p.Challenge) {
		return nil, ErrConflict
	}
	body, err := json.Marshal(p)
	if err != nil {
		return nil, ErrConflict
	}
	message := append([]byte(pairedCustodyDomain), nonce[:]...)
	message = append(message, key[:]...)
	return append(message, body...), nil
}

func (a pairedIssuerAnchor) exportLive(ctx context.Context) bool {
	return teardownExportLive(ctx, a.Expected.IssuedAt, a.Expected.ExpiresAt, time.Now().Unix())
}

func (c pairedCustodian) observe(ctx context.Context) (pairedIssuerAnchor, error) {
	a, current, err := c.Observe(ctx)
	if err != nil || !a.exportLive(ctx) || current != a.Pins.Scope {
		return pairedIssuerAnchor{}, ErrConflict
	}
	return a, nil
}

// Check both sides of signing. A custody change during the signature
// operation invalidates the response even if the first read was current.
func (c pairedCustodian) reply(ctx context.Context, nonce [32]byte) (pairedCustodyProof, []byte, error) {
	var zero pairedCustodyProof
	if !pairedCustodyLive(ctx) || nonce == [32]byte{} || c.Key == [32]byte{} || c.Observe == nil || c.Sign == nil {
		return zero, nil, ErrConflict
	}
	anchor, err := c.observe(ctx)
	if err != nil {
		return zero, nil, ErrConflict
	}
	p, err := anchor.custodyProof(c.Key)
	if err != nil {
		return zero, nil, ErrConflict
	}
	message, err := p.message(nonce, c.Key)
	if err != nil || !anchor.exportLive(ctx) {
		return zero, nil, ErrConflict
	}
	sig, err := c.Sign(ctx, bytes.Clone(message))
	if err != nil || len(sig) != ed25519.SignatureSize || !anchor.exportLive(ctx) {
		return zero, nil, ErrConflict
	}
	sig = bytes.Clone(sig)
	if !ed25519.Verify(c.Key[:], message, sig) || !anchor.exportLive(ctx) {
		return zero, nil, ErrConflict
	}
	if again, err := c.observe(ctx); err != nil || again != anchor || !anchor.exportLive(ctx) {
		return zero, nil, ErrConflict
	}
	return p, sig, nil
}

func (a pairedCustodyAuthority) refresh(ctx context.Context) (pairedCustodyProof, error) {
	var zero pairedCustodyProof
	if !pairedCustodyLive(ctx) || a.Fetch == nil || a.Key == [32]byte{} ||
		!a.Installation.valid() || !commandHash.MatchString(a.Challenge) {
		return zero, ErrConflict
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	if nonce == [32]byte{} || assignmentReviewExpired(ctx) {
		return zero, ErrConflict
	}
	p, sig, err := a.Fetch(ctx, nonce)
	if err != nil || assignmentReviewExpired(ctx) || len(sig) != ed25519.SignatureSize ||
		p.Installation != a.Installation || p.Challenge != a.Challenge {
		return zero, ErrConflict
	}
	message, err := p.message(nonce, a.Key)
	if err != nil || !ed25519.Verify(a.Key[:], message, sig) || assignmentReviewExpired(ctx) {
		return zero, ErrConflict
	}
	return p, nil
}

// Every scope observation requires another signed challenge. This does
// not replace the live SQL, assignment witness or administrator checks.
func (a pairedCustodyAuthority) source(anchor pairedIssuerAnchor) teardownReviewSource {
	return func(ctx context.Context) (teardownReviewScope, error) {
		if ctx == nil || !anchor.exportLive(ctx) {
			return teardownReviewScope{}, ErrConflict
		}
		p, err := a.refresh(ctx)
		if err != nil || !p.matches(anchor, a.Key) || !anchor.exportLive(ctx) {
			return teardownReviewScope{}, ErrConflict
		}
		return anchor.Pins.Scope, nil
	}
}
