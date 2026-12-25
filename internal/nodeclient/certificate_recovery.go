package nodeclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

const certificateRecoveryFile = "certificate-recovery.json"

type CertificateRecoveryPreparation struct {
	NodeID           string `json:"node_id"`
	PriorFingerprint string `json:"prior_fingerprint"`
	CSRSHA256        string `json:"csr_sha256"`
}
type certificateRecoveryPending struct {
	Version               int                            `json:"version"`
	Preparation           CertificateRecoveryPreparation `json:"preparation"`
	SupersededRotation    *pendingRotation               `json:"superseded_rotation,omitempty"`
	PendingRotationSHA256 string                         `json:"pending_rotation_sha256"`
	PreservedSHA256       string                         `json:"preserved_sha256"`
	OldCertificatePEM     []byte                         `json:"old_certificate_pem"`
	KeyPEM                []byte                         `json:"key_pem"`
	CSRPEM                []byte                         `json:"csr_pem"`
	Replacement           *issuedIdentity                `json:"replacement,omitempty"`
}

// OpenCertificateRecovery never creates a new identity. It uses the ordinary
// exclusive state lock and trust pins, but performs no network authentication.
func OpenCertificateRecovery(cfg Config) (*Client, error) {
	if _, e := readStateSecret(cfg.StateDirectory, "identity.json"); e != nil {
		return nil, errors.New("existing protected node identity required")
	}
	return Open(cfg)
}
func recoveryPreserved(s state) string {
	s.KeyPEM = nil
	s.CSRPEM = nil
	s.CertificatePEM = nil
	s.Pending = nil
	b, _ := json.Marshal(s)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func recoveryPendingHash(p *pendingRotation) string {
	b, _ := json.Marshal(p)
	return recoveryDigest(b)
}
func recoveryDigest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func parseRecoveryCertificate(raw []byte) (*x509.Certificate, error) {
	b, rest := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid recovery certificate")
	}
	return x509.ParseCertificate(b.Bytes)
}

// Historical verification proves only which expired local identity is being
// replaced. It never supplies network authority or changes normal TLS checks.
func (c *Client) verifyRecoveryPredecessor(raw []byte) error {
	leaf, e := parseRecoveryCertificate(raw)
	if e != nil {
		return e
	}
	now := time.Now()
	if now.Before(leaf.NotAfter) || now.Before(leaf.NotBefore) || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://shapebox/nodes/"+c.state.NodeID {
		return errors.New("recovery requires exact expired node identity")
	}
	// OPS-05 K3: the predecessor's issuer is the member of the trust set
	// whose key signed it, active or recovery_only (design §2.5).
	member, ok := c.trust.IssuerOf(leaf)
	if !ok {
		return errors.New("expired identity signature is not trusted")
	}
	ca := member.Certificate
	if !ca.IsCA || now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return errors.New("recovery issuer is not currently trusted")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: leaf.NotAfter.Add(-time.Nanosecond), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return errors.New("expired identity signature is not trusted")
	}
	return nil
}
func (c *Client) readCertificateRecovery() (certificateRecoveryPending, error) {
	var p certificateRecoveryPending
	raw, e := readStateSecret(c.cfg.StateDirectory, certificateRecoveryFile)
	if e != nil {
		return p, e
	}
	if len(raw) > 32768 || decodeCommandFile(raw, &p) != nil || p.Version != 1 || p.Preparation.NodeID != c.state.NodeID || p.PreservedSHA256 != recoveryPreserved(c.state) {
		return p, errors.New("recovery state changed")
	}
	old, e := fingerprint(p.OldCertificatePEM)
	if e != nil || old != p.Preparation.PriorFingerprint {
		return p, errors.New("recovery predecessor changed")
	}
	if e = c.verifyRecoveryPredecessor(p.OldCertificatePEM); e != nil {
		return p, e
	}
	csr, e := nodepki.ParseCSR(p.CSRPEM)
	if e != nil || recoveryDigest(csr.Raw) != p.Preparation.CSRSHA256 {
		return p, errors.New("recovery CSR changed")
	}
	block, rest := pem.Decode(p.KeyPEM)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return p, errors.New("invalid recovery key")
	}
	key, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return p, errors.New("invalid recovery key")
	}
	pub, e := publicFromKey(key)
	if e != nil || !bytes.Equal(pub, csr.RawSubjectPublicKeyInfo) {
		return p, errors.New("recovery key mismatch")
	}
	oldLeaf, _ := parseRecoveryCertificate(p.OldCertificatePEM)
	if bytes.Equal(oldLeaf.RawSubjectPublicKeyInfo, pub) {
		return p, errors.New("recovery reused expired key")
	}
	current, e := fingerprint(c.state.CertificatePEM)
	if e != nil {
		return p, e
	}
	if recoveryPendingHash(p.SupersededRotation) != p.PendingRotationSHA256 {
		return p, errors.New("superseded rotation evidence changed")
	}
	if current == old && recoveryPendingHash(c.state.Pending) != p.PendingRotationSHA256 {
		return p, errors.New("pending rotation changed during recovery")
	}
	if current != old {
		if c.state.Pending != nil {
			return p, errors.New("recovered identity retains obsolete rotation")
		}
		if p.Replacement == nil || !bytes.Equal(c.state.CertificatePEM, []byte(p.Replacement.CertificatePEM)) || !bytes.Equal(c.state.KeyPEM, p.KeyPEM) || !bytes.Equal(c.state.CSRPEM, p.CSRPEM) {
			return p, errors.New("node identity changed during recovery")
		}
	}
	return p, nil
}
func (c *Client) saveCertificateRecovery(p certificateRecoveryPending) error {
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > 32768 {
		return errors.New("invalid recovery state")
	}
	// Published below the pinned state directory (SEC-90 slice 3).
	root, e := pinStateRoot(c.cfg.StateDirectory)
	if e != nil {
		return e
	}
	defer root.Close()
	return replaceStateRecordAt(root, ".certificate-recovery-", certificateRecoveryFile, raw, nil)
}

// archiveCompletedRecovery preserves the exact private receipt before a later
// explicit recovery. A pending response against the still-current predecessor
// is never eligible, even if a replacement response was durably received.
func (c *Client) archiveCompletedRecovery() error {
	// The receipt is read, linked to its archive and removed below the
	// state directory, pinned once (SEC-90 slice 3).
	root, err := pinStateRoot(c.cfg.StateDirectory)
	if err != nil {
		return err
	}
	defer root.Close()
	raw, err := readStateSecretAt(root, certificateRecoveryFile)
	if err != nil {
		return err
	}
	var p certificateRecoveryPending
	if len(raw) > 32768 || decodeCommandFile(raw, &p) != nil || p.Version != 1 || p.Preparation.NodeID != c.state.NodeID || p.Replacement == nil {
		return errors.New("unresolved recovery retained")
	}
	current, err := fingerprint(c.state.CertificatePEM)
	if err != nil || current == p.Preparation.PriorFingerprint {
		return errors.New("unresolved recovery retained")
	}
	// The archived replacement must still be a signed identity for this node and
	// its recorded key, even if ordinary rotation has since superseded it.
	leaf, err := parseRecoveryCertificate([]byte(p.Replacement.CertificatePEM))
	if err != nil || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://shapebox/nodes/"+c.state.NodeID {
		return errors.New("invalid completed recovery")
	}
	// The replacement's CA must still be a member of the trust set (a
	// later demote keeps it as recovery_only).
	issuer, ok := c.trust.IssuerOf(leaf)
	if !ok || !bytes.Equal([]byte(p.Replacement.CAPEM), issuer.PEM()) {
		return errors.New("recovery issuer changed")
	}
	ca := issuer.Certificate
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: leaf.NotBefore.Add(time.Second), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return errors.New("invalid completed recovery signature")
	}
	if _, err = tls.X509KeyPair([]byte(p.Replacement.CertificatePEM), p.KeyPEM); err != nil {
		return errors.New("invalid completed recovery key")
	}
	if err = c.verifyRecoveryPredecessor(c.state.CertificatePEM); err != nil {
		return err
	}
	archive := "certificate-recovery-" + recoveryDigest(raw) + ".json"
	// Hard-link publication is no-overwrite and preserves the exact receipt inode.
	if err = linkJournalAt(root, certificateRecoveryFile, archive); err != nil {
		prior, e := readStateSecretAt(root, archive)
		if e != nil || !bytes.Equal(prior, raw) {
			return errors.New("recovery archive conflict")
		}
	}
	if err = syncJournal(root); err != nil {
		return err
	}
	if err = unlinkJournalAt(root, certificateRecoveryFile); err != nil {
		return err
	}
	return syncJournal(root)
}

// PrepareCertificateRecovery is local only (key generation and durable
// writes), so it holds mu throughout, inside identityMu.
func (c *Client) PrepareCertificateRecovery(ctx context.Context) (CertificateRecoveryPreparation, error) {
	c.identityMu.Lock()
	defer c.identityMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	var z CertificateRecoveryPreparation
	if e := ctx.Err(); e != nil {
		return z, e
	}
	if c.unconfirmed != nil && c.unconfirmed.rotation != nil {
		return z, errIdentityUnconfirmed
	}
	if c.lock == nil || len(c.state.NodeID) != 32 {
		return z, errors.New("existing unambiguous node identity required")
	}
	p, e := c.readCertificateRecovery()
	if e == nil {
		current, _ := fingerprint(c.state.CertificatePEM)
		leaf, _ := parseRecoveryCertificate(c.state.CertificatePEM)
		if current == p.Preparation.PriorFingerprint || leaf == nil || time.Now().Before(leaf.NotAfter) {
			return p.Preparation, nil
		}
	}
	if !os.IsNotExist(e) {
		if e = c.archiveCompletedRecovery(); e != nil {
			return z, e
		}
	}
	if e = c.verifyRecoveryPredecessor(c.state.CertificatePEM); e != nil {
		return z, e
	}
	if _, e = tls.X509KeyPair(c.state.CertificatePEM, c.state.KeyPEM); e != nil {
		return z, errors.New("expired identity key mismatch")
	}
	key, csr, e := nodepki.GenerateKeyCSR()
	if e != nil {
		return z, e
	}
	parsed, e := nodepki.ParseCSR(csr)
	if e != nil {
		return z, e
	}
	old, _ := fingerprint(c.state.CertificatePEM)
	p = certificateRecoveryPending{Version: 1, Preparation: CertificateRecoveryPreparation{c.state.NodeID, old, recoveryDigest(parsed.Raw)}, PreservedSHA256: recoveryPreserved(c.state), PendingRotationSHA256: recoveryPendingHash(c.state.Pending), SupersededRotation: c.state.Pending, OldCertificatePEM: append([]byte(nil), c.state.CertificatePEM...), KeyPEM: key, CSRPEM: csr}
	if e = ctx.Err(); e != nil {
		return z, e
	}
	if e = c.saveCertificateRecovery(p); e != nil {
		return z, e
	}
	return p.Preparation, nil
}

// RedeemCertificateRecovery holds identityMu throughout and mu only for local
// state: the redemption request runs unlocked, and the replacement is
// installed only if the same prepared recovery is still durable.
func (c *Client) RedeemCertificateRecovery(ctx context.Context, token string) (CertificateRecoveryPreparation, error) {
	c.identityMu.Lock()
	defer c.identityMu.Unlock()
	var z CertificateRecoveryPreparation
	if e := ctx.Err(); e != nil {
		return z, e
	}
	c.mu.Lock()
	if c.unconfirmed != nil && c.unconfirmed.rotation != nil {
		c.mu.Unlock()
		return z, errIdentityUnconfirmed
	}
	if c.lock == nil || len(token) < 16 || len(token) > 4096 {
		c.mu.Unlock()
		return z, errors.New("invalid certificate recovery request")
	}
	p, e := c.readCertificateRecovery()
	c.mu.Unlock()
	if e != nil {
		return z, e
	}
	var result issuedIdentity
	// Explicitly no expired client certificate, including exact lost-reply replay.
	if e = c.post(ctx, "/v1/node-certificate-recoveries/redeem", map[string]string{"token": token, "csr_pem": string(p.CSRPEM)}, &result, false); e != nil {
		return z, e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	current, e := c.readCertificateRecovery()
	if e != nil {
		return z, e
	}
	if c.lock == nil || current.Preparation != p.Preparation || !bytes.Equal(current.CSRPEM, p.CSRPEM) || !bytes.Equal(current.KeyPEM, p.KeyPEM) {
		return z, errStateChanged
	}
	p = current
	if e = c.validateIssued(result, p.KeyPEM); e != nil {
		return z, e
	}
	if p.Replacement != nil && *p.Replacement != result {
		return z, errors.New("recovery receipt changed")
	}
	p.Replacement = &result
	if e = ctx.Err(); e != nil {
		return z, e
	}
	if e = c.saveCertificateRecovery(p); e != nil {
		return z, e
	}
	next := c.state
	next.Pending = nil
	next.KeyPEM = p.KeyPEM
	next.CSRPEM = p.CSRPEM
	next.CertificatePEM = []byte(result.CertificatePEM)
	if e = c.installIdentity(next, identityInstall{reply: result}); e != nil {
		return z, e
	}
	return p.Preparation, nil
}
