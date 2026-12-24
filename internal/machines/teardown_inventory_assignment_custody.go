package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
)

const assignmentCustodyDomain = "shapebox/teardown-assignment-custody/v1\x00"

// Provision the custodian key and installation selector independently of
// the request and retained files. Fetch receives only the issuer's nonce.
type assignmentCustodyAuthority struct {
	Key          [ed25519.PublicKeySize]byte
	Installation teardownInstallationPins
	Challenge    string
	Fetch        func(context.Context, [32]byte) (assignmentCustodyProof, []byte, error)
}

type assignmentCustodyProof struct {
	Anchor, PlanSHA256 [32]byte
	Installation       teardownInstallationPins
	Challenge          string
}

func (a assignmentIssuerAnchor) custodyProof(key [32]byte) (assignmentCustodyProof, error) {
	p := a.Pins
	if key == [32]byte{} || key == p.Scope.Key || key == p.Keys[0] || key == p.Keys[1] ||
		key == a.Witness || key == a.ResponseKey {
		return assignmentCustodyProof{}, ErrConflict
	}
	_, pin, err := a.encode()
	if err != nil {
		return assignmentCustodyProof{}, ErrConflict
	}
	return assignmentCustodyProof{
		Anchor: pin, PlanSHA256: a.PlanSHA256,
		Installation: p.Scope.Installation, Challenge: p.Scope.Challenge,
	}, nil
}

// Check the complete canonical anchor and key separation before opening
// reviewer connections. The live administrator and history checks still apply.
func (p assignmentCustodyProof) matches(a assignmentIssuerAnchor, key [32]byte) bool {
	want, err := a.custodyProof(key)
	return err == nil && p == want
}

func (p assignmentCustodyProof) message(nonce, key [32]byte) ([]byte, error) {
	if nonce == [32]byte{} || key == [32]byte{} || p.Anchor == [32]byte{} || p.PlanSHA256 == [32]byte{} ||
		!p.Installation.valid() || !commandHash.MatchString(p.Challenge) {
		return nil, ErrConflict
	}
	body, err := json.Marshal(p)
	if err != nil {
		return nil, ErrConflict
	}
	message := append([]byte(assignmentCustodyDomain), nonce[:]...)
	message = append(message, key[:]...)
	return append(message, body...), nil
}

func (a assignmentCustodyAuthority) resolve(ctx context.Context, planSHA [32]byte) (assignmentCustodyProof, error) {
	var zero assignmentCustodyProof
	if !pairedCustodyLive(ctx) || a.Fetch == nil || a.Key == [32]byte{} || planSHA == [32]byte{} ||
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
		p.Installation != a.Installation || p.Challenge != a.Challenge || p.PlanSHA256 != planSHA {
		return zero, ErrConflict
	}
	message, err := p.message(nonce, a.Key)
	if err != nil || !ed25519.Verify(a.Key[:], message, sig) || assignmentReviewExpired(ctx) {
		return zero, ErrConflict
	}
	return p, nil
}
