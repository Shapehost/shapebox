//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"
)

// Carry only public witness material over the one child channel. A
// preconfigured installer must still validate the signature for its own
// challenge and its independently computed observer trust.
type ins01LaunchChallenge struct {
	Role, Reviewed, Node, Installation string
	Nonce                              [32]byte
}

type ins01LaunchAnswer struct {
	Query     ins01LaunchChallenge
	Inventory *upgradeCurrentReply
	Head      *upgradeIssuerHead
	Signature []byte
}

func (q ins01LaunchChallenge) matches(reviewed, node, installation string) bool {
	return validHash(reviewed) && upgradeID.MatchString(node) && validHash(installation) &&
		q.Reviewed == reviewed && q.Node == node && q.Installation == installation && q.Nonce != ([32]byte{}) &&
		(q.Role == "issuer" || q.Role == "inventory")
}

func (a ins01LaunchAnswer) valid(q ins01LaunchChallenge) bool {
	if a.Query != q {
		return false
	}
	if q.Role == "issuer" {
		return a.Inventory == nil && a.Head != nil && a.Head.Count == 1 && validHash(a.Head.SHA256) && len(a.Signature) == ed25519.SignatureSize
	}
	r := a.Inventory
	return q.Role == "inventory" && a.Head == nil && a.Signature == nil && r != nil && r.bounded() && len(r.Proofs) == 0 && len(r.Signature) == ed25519.SignatureSize
}

func (d *ins01LaunchDraft) answer(ctx context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
	var zero ins01LaunchAnswer
	if d == nil || d.authorities == nil || d.in.protected == nil || upgradeReviewExpired(ctx) || !time.Now().Before(d.scope.forward) ||
		!q.matches(d.reviewed, d.scope.node, hash([]byte(d.in.catalog.Initial.Completion))) || d.in.protected(ctx) != nil {
		return zero, ErrRecoveryRequired
	}
	response := ins01LaunchAnswer{Query: q}
	if q.Role == "issuer" {
		head, sig, err := d.in.witness.Fetch(ctx, q.Node, q.Installation, q.Nonce)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		response.Head, response.Signature = &head, sig
	} else {
		got, err := d.in.catalog.Fetch(ctx, q.Node, q.Nonce)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		response.Inventory = &got
	}
	if !response.valid(q) || upgradeReviewExpired(ctx) || d.in.protected(ctx) != nil ||
		!time.Now().Before(d.scope.forward) {
		return zero, ErrRecoveryRequired
	}
	return response, nil
}

type ins01LaunchForward func(context.Context, ins01LaunchChallenge) (ins01LaunchAnswer, error)

// The slot binds both public keys and the exact installation. The parent
// only signs the independently retained statement. Never forward a caller's
// bytes to a signer.
func ins01InstallPublicWitnesses(in *installedObservationInput, reviewed, trust string, inventory, issuer ed25519.PublicKey, send ins01LaunchForward) error {
	if in == nil || !ins01WitnessInputs(*in) || !validHash(reviewed) || !validHash(trust) || len(inventory) != ed25519.PublicKeySize ||
		len(issuer) != ed25519.PublicKeySize || bytes.Equal(inventory, issuer) || send == nil {
		return ErrRecoveryRequired
	}
	next := in.cloneTrust()
	node := next.catalog.NodeID
	install := hash([]byte(next.catalog.Initial.Completion))
	exchange := func(step context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
		var zero ins01LaunchAnswer
		if !q.matches(reviewed, node, install) || upgradeReviewExpired(step) || next.protected(step) != nil {
			return zero, ErrRecoveryRequired
		}
		out, err := send(step, q)
		if err != nil || !out.valid(q) || upgradeReviewExpired(step) || next.protected(step) != nil {
			return zero, ErrRecoveryRequired
		}
		return out, nil
	}
	next.witness = upgradeIssuerWitness{Key: bytes.Clone(issuer), Fetch: func(ctx context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
		reply, err := exchange(ctx, ins01LaunchChallenge{"issuer", reviewed, node, install, nonce})
		if err != nil {
			return upgradeIssuerHead{}, nil, ErrRecoveryRequired
		}
		return *reply.Head, bytes.Clone(reply.Signature), nil
	}}
	next.catalog.Witness = bytes.Clone(inventory)
	next.catalog.Fetch = func(ctx context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
		reply, err := exchange(ctx, ins01LaunchChallenge{"inventory", reviewed, node, install, nonce})
		if err != nil {
			return upgradeCurrentReply{}, ErrRecoveryRequired
		}
		r := reply.Inventory
		return upgradeCurrentReply{Envelope: r.Envelope, Proofs: []string{}, Signature: bytes.Clone(r.Signature)}, nil
	}
	if next.trustDigest(hash(next.ca)) != trust {
		return ErrRecoveryRequired
	}
	*in = next
	return nil
}
