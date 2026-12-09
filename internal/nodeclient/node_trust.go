package nodeclient

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// Node trust set (OPS-05 K3, docs/design/authority-key-rotation.md §2.4;
// INS-01 amendment docs/design/node-service-upgrade.md §7.3).
//
// node-ca.pem is a nodepki.NodeTrust: format 1 (one CA, active) or format 2
// (one or two CAs with roles). The agent accepts a new certificate only when
// the control plane names an active member as its ca_pem, and verifies the
// certificate under that member alone. A recovery_only member verifies only
// the node's own expired predecessor in certificate recovery.
//
// identity.json still binds the SHA-256 of the exact file bytes. A changed
// file is accepted at open only through a rebind record that the root-run
// node-local command (shapebox node trust-stage) wrote beside the state: it names
// exactly the bound hash and the file's hash, carries the old set, and the new
// set must be the record's step applied to the old set, with the installed
// certificate's issuer still active. The agent then rewrites identity.json
// with the new hash. Any other change still stops it with "node state trust
// mismatch". The record is not an authenticator (the agent's UID owns the
// state directory); it is the anti-drift check the hash binding always was:
// the agent only decides whether to accept a file root put in place.

// NodeCARebindFile is the rebind record in the agent state directory.
const NodeCARebindFile = "node-ca-rebind.json"

// NodeCARebindVersion is the record version.
const NodeCARebindVersion = 1

// NodeCARebind is the record shapebox node trust-stage writes. It holds public
// certificates only. The agent keeps it after a rebind: the tool reads it
// back for unstage and for the list of CAs that left the active role.
type NodeCARebind struct {
	Version    int    `json:"version"`
	Step       string `json:"step"`
	FromSHA256 string `json:"from_sha256"`
	ToSHA256   string `json:"to_sha256"`
	// FromSet is the old file's exact bytes.
	FromSet []byte `json:"from_set"`
	// Removed lists the SPKI identities (hex) that a demote or drop took out
	// of the active role, this step's and every earlier one's.
	Removed    []string  `json:"removed_spki_sha256"`
	RecordedAt time.Time `json:"recorded_at"`
}

// DecodeNodeCARebind reads a rebind record strictly.
func DecodeNodeCARebind(raw []byte) (NodeCARebind, error) {
	var r NodeCARebind
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > 4*nodepki.MaxPEMBytes || d.Decode(&r) != nil || d.Decode(&struct{}{}) != io.EOF || r.Version != NodeCARebindVersion || r.Removed == nil || len(r.Removed) > 64 {
		return NodeCARebind{}, errors.New("invalid node CA rebind record")
	}
	for _, s := range r.Removed {
		if b, e := hex.DecodeString(s); e != nil || len(b) != sha256.Size || hex.EncodeToString(b) != s {
			return NodeCARebind{}, errors.New("invalid node CA rebind record")
		}
	}
	return r, nil
}

// RemovedIdentities returns Removed as SPKI identities.
func (r NodeCARebind) RemovedIdentities() [][32]byte {
	out := make([][32]byte, 0, len(r.Removed))
	for _, s := range r.Removed {
		var id [32]byte
		b, _ := hex.DecodeString(s)
		copy(id[:], b)
		out = append(out, id)
	}
	return out
}

// installedLeaf parses the installed certificate, or returns nil when the
// node has none.
func installedLeaf(certPEM []byte) (*x509.Certificate, error) {
	if len(certPEM) == 0 {
		return nil, nil
	}
	block, rest := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid installed certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// InstalledIssuer returns the SPKI identity of the member of t that signed
// the installed certificate certPEM, or nil when there is no certificate.
// A certificate that no member signed is an error.
func InstalledIssuer(t *nodepki.NodeTrust, certPEM []byte) (*[32]byte, error) {
	leaf, err := installedLeaf(certPEM)
	if err != nil || leaf == nil {
		return nil, err
	}
	m, ok := t.IssuerOf(leaf)
	if !ok {
		return nil, errors.New("installed certificate issuer is not in the node trust set")
	}
	id := m.ID.SPKISHA256
	return &id, nil
}

// rebindNodeTrust accepts a node-ca.pem whose hash differs from the bound
// one, only through a matching rebind record, and binds the new hash. Call it
// during open, before the client is shared. The record is read, and the
// identity saved, below the state directory open pinned (SEC-90 slice 3).
func (c *Client) rebindNodeTrust(root *os.File, fileHash [32]byte) error {
	raw, err := readStateSecretAt(root, NodeCARebindFile)
	if err != nil {
		return err
	}
	r, err := DecodeNodeCARebind(raw)
	if err != nil {
		return err
	}
	fromHash := sha256.Sum256(r.FromSet)
	if r.FromSHA256 != c.state.NodeCAHash || r.ToSHA256 != hex.EncodeToString(fileHash[:]) || hex.EncodeToString(fromHash[:]) != r.FromSHA256 {
		return errors.New("node CA rebind record does not match")
	}
	from, err := nodepki.ParseNodeTrust(r.FromSet)
	if err != nil {
		return err
	}
	issuer, err := InstalledIssuer(from, c.state.CertificatePEM)
	if err != nil {
		return err
	}
	if err = nodepki.CheckNodeTrustStep(r.Step, from, c.trust, nodepki.NodeTrustStepCheck{InstalledIssuer: issuer}); err != nil {
		return err
	}
	c.state.NodeCAHash = r.ToSHA256
	return c.saveAt(root)
}

// installedIdentity is the installed certificate with the active member that
// issued it as its CA, for the start-time and delivery self-checks. When no
// active member signed it, CAPEM is empty and validateIssued refuses.
func (c *Client) installedIdentity(node string) issuedIdentity {
	id := issuedIdentity{NodeID: node, CertificatePEM: string(c.state.CertificatePEM)}
	if leaf, err := installedLeaf(c.state.CertificatePEM); err == nil && leaf != nil {
		if m, ok := c.trust.IssuerOf(leaf); ok && m.Role == nodepki.NodeTrustActive {
			id.CAPEM = string(m.PEM())
		}
	}
	return id
}

// verifyUnder verifies a new client certificate under one trust-set member
// alone (OPS-05 K3: the CP names it as ca_pem, and it must be active).
func verifyUnder(m nodepki.NodeTrustMember, leaf *x509.Certificate) error {
	roots := x509.NewCertPool()
	roots.AddCert(m.Certificate)
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}

// nodeCATrustReport is the heartbeat report of the set loaded at open.
func (c *Client) nodeCATrustReport(certPEM []byte) nodepki.NodeCATrustReport {
	issuer, _ := InstalledIssuer(c.trust, certPEM)
	return c.trust.Report(sha256.Sum256(c.nodeCA), issuer)
}
