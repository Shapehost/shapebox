package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"slices"
	"time"
)

// Private offline counterpart to upgradeCurrentSource.current. Provision
// the latest ordered digest outside the observation store and the reader.
// The responder's own protected scanner must cover the entire retained
// journal. Its catalog supplies installation and publisher pins only.
// Neither the caller nor the observation supplies a signing key or a tip
// to promote. This comparison cannot establish external custody by itself.
type upgradeCurrentResponder struct {
	catalog upgradeCurrentSource
	issuer  ed25519.PublicKey
	latest  string
	observe func(context.Context) (upgradeCurrentReply, error)
	scan    upgradeScanner
	sign    func(context.Context, []byte) ([]byte, error)
}

// Check every publisher, including unused releases, against both
// witnesses and all active and retired execution keys before cloning.
func (r upgradeCurrentResponder) independent(ctx context.Context) bool {
	s := r.catalog
	if !s.boundedPins() || len(r.issuer) != ed25519.PublicKeySize || len(s.Initial.RuntimeTrust) > maxJSON ||
		[32]byte(s.Witness) == [32]byte{1} || [32]byte(r.issuer) == [32]byte{1} {
		return false
	}
	roles := upgradeIssuerResponder{
		prior: upgradeIssuerStatement{NodeID: s.NodeID, Trust: hash([]byte(s.Initial.RuntimeTrust))},
		trust: s.Initial.RuntimeTrust, key: [32]byte(r.issuer), journal: [32]byte(s.Witness),
	}
	for digest, archive := range s.Releases {
		if len(digest) != 64 || !validHash(digest) || [32]byte(archive.Key) == [32]byte{1} {
			return false
		}
		roles.publishers = append(roles.publishers, [32]byte(archive.Key))
	}
	return roles.independent(ctx)
}

func (r upgradeCurrentResponder) read(ctx context.Context) (upgradeCurrentReply, error) {
	var zero upgradeCurrentReply
	if upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	head, err := r.observe(ctx)
	if err != nil || upgradeReviewExpired(ctx) || head.Signature != nil || !head.bounded() || head.digest() != r.latest {
		return zero, ErrRecoveryRequired
	}
	head.Proofs = slices.Clone(head.Proofs)
	if _, err := r.catalog.verifySnapshotHistory(ctx, head, r.scan); err != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return head, nil
}

func (r upgradeCurrentResponder) reply(ctx context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
	return r.replyFor(ctx, node, nonce, "")
}

func (r upgradeCurrentResponder) replyFor(ctx context.Context, node string, nonce [32]byte, reportDigest string) (upgradeCurrentReply, error) {
	var zero upgradeCurrentReply
	if upgradeReviewExpired(ctx) || nonce == [32]byte{} || !upgradeID.MatchString(node) || node != r.catalog.NodeID ||
		r.observe == nil || r.scan == nil || r.sign == nil || len(r.latest) != 64 || !validHash(r.latest) {
		return zero, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !r.independent(ctx) {
		return zero, ErrRecoveryRequired
	}
	r.catalog = r.catalog.clonePins()
	first, err := r.read(ctx)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	msg := upgradeCurrentMessage(nonce, reportDigest, r.latest)
	sig, err := r.sign(ctx, bytes.Clone(msg))
	if err != nil || upgradeReviewExpired(ctx) || !ed25519.Verify(r.catalog.Witness, msg, sig) {
		return zero, ErrRecoveryRequired
	}
	first.Signature = bytes.Clone(sig)
	after, err := r.read(ctx)
	if err != nil || after.Envelope != first.Envelope || !slices.Equal(after.Proofs, first.Proofs) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return first, nil
}
