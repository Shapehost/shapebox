package nodeclient

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// RequestError exposes retry classification without including credentials or URLs.
type RequestError struct {
	Status    int
	Retryable bool
	// Reason is a typed control-plane refusal reason that node logic acts on;
	// only reasons a caller recognizes are kept (checkpointPost, and the
	// node's constant text for the typed qualification refusals,
	// qualificationRefusalReason).
	Reason string
}

func (e *RequestError) Error() string { return "control-plane request failed" }

// Keep the validated reply available during bounded backoff in node-agent run.
// Retrying the local write does not require the predecessor certificate.
type rotationInstallError struct{ cause error }

func (e *rotationInstallError) Error() string { return "cannot persist rotated identity" }
func (e *rotationInstallError) Unwrap() error { return e.cause }

// RotationInstallFailed distinguishes local persistence trouble after issuance
// from a control-plane outage.
func RotationInstallFailed(err error) bool {
	var install *rotationInstallError
	return errors.As(err, &install)
}

// Retryable reports a retryable control-plane or rotation install failure, or a result discarded
// because the state it started from changed (errStateChanged).
func Retryable(err error) bool {
	var e *RequestError
	var o *oversizedReply
	return RotationInstallFailed(err) || (errors.As(err, &e) && e.Retryable) || errors.Is(err, errStateChanged) || errors.As(err, &o)
}

type pendingRotation struct {
	Key            string `json:"key"`
	KeyPEM         []byte `json:"key_pem"`
	CSRPEM         []byte `json:"csr_pem"`
	OldFingerprint string `json:"old_fingerprint"`
	Installed      bool   `json:"installed"`
}
type issuedIdentity struct {
	NodeID         string `json:"node_id"`
	CertificatePEM string `json:"certificate_pem"`
	CAPEM          string `json:"ca_pem"`
}

var errIdentityUnconfirmed = errors.New("identity installation requires retry or reopen")

type identityInstall struct {
	reply    issuedIdentity
	rotation *pendingRotation // nil for explicit certificate recovery
}

// Called with mu and identityMu held after validating the reply. A failed
// directory sync can leave the new file visible. Never overwrite it with
// the predecessor or publish the new credentials to callers on failure.
func (c *Client) installIdentity(next state, install identityInstall) error {
	if c.unconfirmed != nil && *c.unconfirmed != install {
		return errIdentityUnconfirmed
	}
	c.unconfirmed = &install
	root, err := pinStateRoot(c.cfg.StateDirectory)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := writeIdentityAt(root, next); err != nil {
		return err
	}
	c.state = next
	c.unconfirmed = nil
	return nil
}

func fingerprint(certPEM []byte) (string, error) {
	block, rest := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return "", errors.New("invalid certificate")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", err
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}
func (c *Client) validatePending() error {
	p := c.state.Pending
	if p == nil {
		return nil
	}
	if len(p.Key) != 32 || len(p.OldFingerprint) != 64 {
		return errors.New("invalid pending rotation")
	}
	if _, err := hex.DecodeString(p.Key); err != nil {
		return errors.New("invalid rotation key")
	}
	csr, err := nodepki.ParseCSR(p.CSRPEM)
	if err != nil {
		return err
	}
	// Validate the staged private key against its signed CSR.
	keyBlock, _ := pem.Decode(p.KeyPEM)
	if keyBlock == nil {
		return errors.New("invalid pending key")
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return err
	}
	public, err := publicFromKey(key)
	if err != nil || !bytes.Equal(public, csr.RawSubjectPublicKeyInfo) {
		return errors.New("pending CSR key mismatch")
	}
	current, err := fingerprint(c.state.CertificatePEM)
	if err != nil {
		return err
	}
	if p.Installed {
		if current == p.OldFingerprint || !bytes.Equal(c.state.KeyPEM, p.KeyPEM) || !bytes.Equal(c.state.CSRPEM, p.CSRPEM) {
			return errors.New("installed rotation mismatch")
		}
	} else if current != p.OldFingerprint {
		return errors.New("rotation predecessor mismatch")
	}
	return nil
}
func (c *Client) validateIssued(result issuedIdentity, key []byte) error {
	if c.cfg.ExpectedNodeID != "" && result.NodeID != c.cfg.ExpectedNodeID {
		return errors.New("issued node differs from expected identity")
	}
	// OPS-05 K3: ca_pem must name an active member of the trust set.
	member, ok := c.trust.ActiveFor([]byte(result.CAPEM))
	if !ok {
		return errors.New("issuer pin mismatch")
	}
	block, rest := pem.Decode([]byte(result.CertificatePEM))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("invalid issued certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	// The root is that one member, never every member, so a recovery_only
	// CA cannot authorize a new leaf.
	if err = verifyUnder(member, cert); err != nil {
		return errors.New("untrusted issued certificate")
	}
	if result.NodeID != c.state.NodeID || len(cert.URIs) != 1 || cert.URIs[0].String() != "spiffe://shapebox/nodes/"+c.state.NodeID || cert.IsCA {
		return errors.New("rotation identity mismatch")
	}
	_, err = tls.X509KeyPair([]byte(result.CertificatePEM), key)
	return err
}

// Rotate durably stages a new key before requesting issuance. Retries reuse the
// exact CSR; an installed identity is acknowledged before clearing its receipt.
//
// Acknowledgement retires the previous certificate at the control plane, which
// closes every relay connection still using it. Rotate therefore acknowledges
// only after the running relays handed over to connections dialed with the new
// certificate (relay_handoff.go), waiting a bounded time per call. While they
// have not, Rotate returns nil with the rotation still pending; RotationDue
// stays true and a later call acknowledges. After relayHandoffBound the
// acknowledgement proceeds regardless, inside the five-minute overlap.
func (c *Client) Rotate(ctx context.Context) error {
	cert, err := c.installRotation(ctx)
	if err != nil || cert == nil {
		return err
	}
	if !c.relays.handedOver(ctx, cert) {
		return ctx.Err()
	}
	return c.acknowledgeRotation(ctx)
}

// installRotation returns the installed certificate awaiting acknowledgement.
// It holds identityMu throughout and mu only for local state: the issuance
// request runs unlocked, and its result is installed only if the same pending
// rotation is still staged and not yet installed.
func (c *Client) installRotation(ctx context.Context) ([]byte, error) {
	c.identityMu.Lock()
	defer c.identityMu.Unlock()
	c.mu.Lock()
	if c.revoked {
		c.mu.Unlock()
		return nil, ErrNodeRevoked
	}
	if c.lock == nil {
		c.mu.Unlock()
		return nil, errors.New("client closed")
	}
	if len(c.state.CertificatePEM) == 0 {
		c.mu.Unlock()
		return nil, errors.New("node not enrolled")
	}
	if retry := c.unconfirmed; retry != nil {
		defer c.mu.Unlock()
		if retry.rotation == nil || retry.rotation != c.state.Pending {
			return nil, errIdentityUnconfirmed
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// The predecessor's overlap may have ended since issuance. Retry
		// the local install without a new request under that identity.
		return c.finishRotation(retry.rotation, retry.reply)
	}
	if c.state.Pending == nil {
		old, err := fingerprint(c.state.CertificatePEM)
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
		key, csr, err := nodepki.GenerateKeyCSR()
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
		var id [16]byte
		if _, err = rand.Read(id[:]); err != nil {
			c.mu.Unlock()
			return nil, err
		}
		c.state.Pending = &pendingRotation{Key: hex.EncodeToString(id[:]), KeyPEM: key, CSRPEM: csr, OldFingerprint: old}
	}
	// Repeat the durable write on every retry, including a previous fsync failure.
	if err := c.save(); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	p := c.state.Pending
	if p.Installed {
		defer c.mu.Unlock()
		return append([]byte(nil), c.state.CertificatePEM...), nil
	}
	rotationKey, csrPEM := p.Key, p.CSRPEM
	c.mu.Unlock()
	var result issuedIdentity
	// The persisted rotation key and CSR make the issuance idempotent: the
	// control plane returns the same identity for them.
	if err := c.post(ctx, "/v1/nodes/rotate", map[string]string{"rotation_key": rotationKey, "csr_pem": string(csrPEM)}, &result, true); err != nil {
		return nil, oversizedRetry("rotation", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lock == nil || c.state.Pending != p || p.Installed || p.Key != rotationKey {
		return nil, errStateChanged
	}
	return c.finishRotation(p, result)
}

func (c *Client) finishRotation(p *pendingRotation, result issuedIdentity) ([]byte, error) {
	if err := c.validateIssued(result, p.KeyPEM); err != nil {
		return nil, err
	}
	next, installed := c.state, *p
	installed.Installed = true
	next.Pending = &installed
	next.KeyPEM = p.KeyPEM
	next.CSRPEM = p.CSRPEM
	next.CertificatePEM = []byte(result.CertificatePEM)
	if err := c.installIdentity(next, identityInstall{reply: result, rotation: p}); err != nil {
		if errors.Is(err, errIdentityUnconfirmed) {
			return nil, err
		}
		return nil, &rotationInstallError{cause: err}
	}
	return append([]byte(nil), c.state.CertificatePEM...), nil
}

// acknowledgeRotation clears the installed rotation after the control plane
// acknowledged it. The acknowledgement request runs without mu; the pending
// record is cleared only if it is still the one acknowledged.
func (c *Client) acknowledgeRotation(ctx context.Context) error {
	c.identityMu.Lock()
	defer c.identityMu.Unlock()
	c.mu.Lock()
	if c.lock == nil {
		c.mu.Unlock()
		return errors.New("client closed")
	}
	if c.unconfirmed != nil {
		c.mu.Unlock()
		return errIdentityUnconfirmed
	}
	p := c.state.Pending
	if p == nil {
		c.mu.Unlock()
		return nil
	}
	if !p.Installed {
		c.mu.Unlock()
		return errors.New("rotation not installed")
	}
	rotationKey := p.Key
	c.mu.Unlock()
	var result struct {
		Acknowledged bool `json:"acknowledged"`
	}
	if err := c.post(ctx, "/v1/nodes/rotate/ack", map[string]string{"rotation_key": rotationKey}, &result, true); err != nil {
		return oversizedRetry("rotation acknowledgement", err)
	}
	if !result.Acknowledged {
		return errors.New("rotation not acknowledged")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unconfirmed != nil {
		return errIdentityUnconfirmed
	}
	if c.state.Pending != p {
		return errStateChanged
	}
	c.state.Pending = nil
	if err := c.save(); err != nil {
		c.state.Pending = p
		return err
	}
	return nil
}
func (c *Client) RotationDue() (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lock == nil {
		return false, errors.New("client closed")
	}
	if c.state.Pending != nil {
		return true, nil
	}
	block, _ := pem.Decode(c.state.CertificatePEM)
	if block == nil {
		return false, errors.New("node not enrolled")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, err
	}
	return time.Until(cert.NotAfter) <= 15*time.Minute, nil
}

func publicFromKey(key any) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("invalid signer")
	}
	return x509.MarshalPKIXPublicKey(signer.Public())
}
