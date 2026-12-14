package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"time"
)

// Private offline counterpart to upgradeIssuerWitness.current. Provision
// prior, the original trust bytes and all key pins independently of the
// requester. Only the authenticated source selects the latest committed
// statement, complete issuer history and separately verified journal use.
// A missing journal scan differs from an explicitly empty one.
type upgradeIssuerObservation struct {
	current upgradeIssuerStatement
	rows    []string
	used    upgradeConsumption
}

// An independent checkpoint service must authenticate the complete head
// even when the journal has no record of an unused issuance.
const upgradeIssuerCheckpointDomain = "linux_node_service_upgrade_issuer_checkpoint/v1\x00"

type upgradeIssuerResponder struct {
	checkpoint   upgradeIssuerWitness
	prior        upgradeIssuerStatement
	trust        string
	key, journal [ed25519.PublicKeySize]byte
	publishers   [][ed25519.PublicKeySize]byte
	observe      func(context.Context) (upgradeIssuerObservation, error)
	sign         func(context.Context, []byte) ([]byte, error)
}

func (r upgradeIssuerResponder) independent(ctx context.Context) bool {
	if r.key == [32]byte{} || r.journal == [32]byte{} || r.key == r.journal ||
		len(r.publishers) == 0 || len(r.trust) > maxJSON || hash([]byte(r.trust)) != r.prior.Trust {
		return false
	}
	var trust runtimeTrustDocument
	if validateRuntimeTrust([]byte(r.trust)) != nil || decode([]byte(r.trust), &trust) != nil || trust.NodeID != r.prior.NodeID {
		return false
	}
	execution := func(key [32]byte) bool {
		k := base64.RawURLEncoding.EncodeToString(key[:])
		return k == trust.PublicKey || slices.Contains(trust.RetiredPublicKeys, k)
	}
	if execution(r.key) || execution(r.journal) {
		return false
	}
	for _, pub := range r.publishers {
		if upgradeReviewExpired(ctx) || pub == [32]byte{} || pub == r.key || pub == r.journal || execution(pub) {
			return false
		}
	}
	return true
}

func (r upgradeIssuerResponder) read(ctx context.Context) (upgradeIssuerObservation, error) {
	var zero upgradeIssuerObservation
	if upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	p := r.prior
	o, err := r.observe(ctx)
	c := o.current
	if err != nil || upgradeReviewExpired(ctx) || c.NodeID != p.NodeID || c.Installation != p.Installation || c.Trust != p.Trust ||
		verifyUpgradeIssuerHistory(p.NodeID, p.Installation, []byte(r.trust), upgradeIssuerHead{p.Count, p.Head},
			upgradeIssuerHead{c.Count, c.Head}, o.rows, o.used) != nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	// The source can reuse its buffers across the signing callback.
	o.rows = slices.Clone(o.rows)
	o.used = maps.Clone(o.used)
	head, err := r.checkpoint.challenge(ctx, p.NodeID, p.Installation, p.Trust, upgradeIssuerCheckpointDomain)
	if err != nil || head != (upgradeIssuerHead{c.Count, c.Head}) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return o, nil
}

// reply accepts a scope and challenge only. Never sign a proposed tip.
// The signer is a trusted internal operation. A signature is disclosed
// only after a stable second read. Neither read promotes a checkpoint.
func (r upgradeIssuerResponder) reply(ctx context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
	var zero upgradeIssuerHead
	if upgradeReviewExpired(ctx) || r.observe == nil || r.sign == nil || nonce == [32]byte{} ||
		!upgradeID.MatchString(node) || node != r.prior.NodeID || !validHash(install) || install != r.prior.Installation {
		return zero, nil, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Publisher pins are deployment inputs. Include the whole list in
	// the review budget before starting either source observation.
	if !r.independent(ctx) || r.checkpoint.Fetch == nil || len(r.checkpoint.Key) != ed25519.PublicKeySize {
		return zero, nil, ErrRecoveryRequired
	}
	// Check the checkpoint signer against every trust role before invoking
	// either source. Pin its bytes across both observations.
	roles := r
	roles.key = [32]byte(r.checkpoint.Key)
	if roles.key == r.key || roles.key == [32]byte{1} || !roles.independent(ctx) {
		return zero, nil, ErrRecoveryRequired
	}
	r.checkpoint.Key = roles.key[:]
	first, err := r.read(ctx)
	if err != nil {
		return zero, nil, ErrRecoveryRequired
	}
	body, err := json.Marshal(first.current)
	if err != nil || upgradeReviewExpired(ctx) {
		return zero, nil, ErrRecoveryRequired
	}
	message := append([]byte(upgradeIssuerWitnessDomain), nonce[:]...)
	message = append(message, body...)
	sig, err := r.sign(ctx, bytes.Clone(message))
	if err != nil || len(sig) != ed25519.SignatureSize || upgradeReviewExpired(ctx) {
		return zero, nil, ErrRecoveryRequired
	}
	sig = bytes.Clone(sig)
	if !ed25519.Verify(r.key[:], message, sig) || upgradeReviewExpired(ctx) {
		return zero, nil, ErrRecoveryRequired
	}
	after, err := r.read(ctx)
	if err != nil || after.current != first.current || !slices.Equal(after.rows, first.rows) || !maps.Equal(after.used, first.used) || upgradeReviewExpired(ctx) {
		return zero, nil, ErrRecoveryRequired
	}
	return upgradeIssuerHead{first.current.Count, first.current.Head}, sig, nil
}
