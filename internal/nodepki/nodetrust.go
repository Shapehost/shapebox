package nodepki

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"slices"
	"time"
)

// Node trust set (OPS-05 K3, docs/design/authority-key-rotation.md §2.4,
// §2.5; INS-01 amendment docs/design/node-service-upgrade.md §7.3).
//
// A node's node-ca.pem names the node CAs it trusts. Format 1 is today's
// file: one CERTIFICATE block, read as one active member. Format 2 is a small
// JSON document with one or two members, each one self-signed CA certificate
// with a role:
//
//   - active: the node accepts a new certificate (enrollment, rotation,
//     recovery) only when the control plane returns this CA as its ca_pem, and
//     verifies the certificate under this CA alone;
//   - recovery_only: verifies only the node's own expired predecessor in
//     expired-certificate recovery, never a new certificate.
//
// The JSON document is not PEM: a JSON string cannot hold a raw newline, so
// no "-----BEGIN" in it starts a line and pem.Decode finds no block. A
// pre-K3 node agent therefore fails closed on a format 2 file at its first
// pin comparison instead of trusting a recovery_only member as a full root.
// The writer emits the canonical compact form only, and the reader refuses
// any other bytes, so a set has exactly one encoding.

const (
	NodeTrustActive       = "active"
	NodeTrustRecoveryOnly = "recovery_only"
	// MaxNodeTrustMembers bounds a node trust set: the active CA and one
	// successor, or the active CA and one recovery-only predecessor.
	MaxNodeTrustMembers = 2
	// NodeTrustFormat2 is the JSON document's version.
	NodeTrustFormat2 = 2
)

// NodeTrustMember is one CA of a node trust set.
type NodeTrustMember struct {
	Role        string
	Certificate *x509.Certificate
	ID          CAIdentity
}

// PEM is the member's certificate as one CERTIFICATE block.
func (m NodeTrustMember) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.Certificate.Raw})
}

// NodeTrust is a parsed node trust set. Members keep the file's order.
type NodeTrust struct {
	Format  int
	Members []NodeTrustMember
}

type nodeTrustDocument struct {
	Version int                     `json:"version"`
	Members []nodeTrustDocumentItem `json:"members"`
}

type nodeTrustDocumentItem struct {
	Role           string `json:"role"`
	CertificatePEM string `json:"certificate_pem"`
}

// ParseNodeTrust reads a node-ca.pem of format 1 or 2. Format 1 is exactly
// one CERTIFICATE block, optionally followed by white space (a file with more
// blocks has no known roles and is refused). Format 2 must be the canonical
// document EncodeNodeTrust writes, with one or two self-signed CA members
// with distinct keys and at least one active member.
func ParseNodeTrust(raw []byte) (*NodeTrust, error) {
	if len(raw) == 0 || len(raw) > MaxPEMBytes {
		return nil, errors.New("node trust set size outside bounds")
	}
	if first := bytes.TrimLeft(raw, " \t\r\n"); len(first) > 0 && first[0] == '{' {
		return parseNodeTrustDocument(raw)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("node trust set format 1 must be one CERTIFICATE block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid node CA certificate")
	}
	id, err := IdentityOf(cert)
	if err != nil {
		return nil, errors.New("invalid node CA certificate")
	}
	return &NodeTrust{Format: 1, Members: []NodeTrustMember{{Role: NodeTrustActive, Certificate: cert, ID: id}}}, nil
}

func parseNodeTrustDocument(raw []byte) (*NodeTrust, error) {
	var doc nodeTrustDocument
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&doc) != nil || d.Decode(&struct{}{}) != io.EOF {
		return nil, errors.New("invalid node trust set document")
	}
	if doc.Version != NodeTrustFormat2 {
		return nil, errors.New("unsupported node trust set version")
	}
	if len(doc.Members) == 0 || len(doc.Members) > MaxNodeTrustMembers {
		return nil, errors.New("node trust set must have one or two members")
	}
	t := &NodeTrust{Format: NodeTrustFormat2}
	for _, item := range doc.Members {
		if item.Role != NodeTrustActive && item.Role != NodeTrustRecoveryOnly {
			return nil, errors.New("unknown node trust set role")
		}
		cert, err := ParseCA([]byte(item.CertificatePEM))
		if err != nil {
			return nil, errors.New("invalid node trust set member")
		}
		id, err := IdentityOf(cert)
		if err != nil {
			return nil, errors.New("invalid node trust set member")
		}
		t.Members = append(t.Members, NodeTrustMember{Role: item.Role, Certificate: cert, ID: id})
	}
	if err := t.check(); err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, t.Encode()) {
		return nil, errors.New("node trust set document is not canonical")
	}
	return t, nil
}

// check is the shape rule of every set: one or two members, distinct keys,
// at least one active member.
func (t *NodeTrust) check() error {
	if len(t.Members) == 0 || len(t.Members) > MaxNodeTrustMembers {
		return errors.New("node trust set must have one or two members")
	}
	active := 0
	for i, m := range t.Members {
		if m.Role == NodeTrustActive {
			active++
		}
		for _, o := range t.Members[:i] {
			if o.ID.SPKISHA256 == m.ID.SPKISHA256 {
				return errors.New("node trust set members share a key")
			}
		}
	}
	if active == 0 {
		return errors.New("node trust set has no active member")
	}
	return nil
}

// Encode returns the canonical format 2 document.
func (t *NodeTrust) Encode() []byte {
	doc := nodeTrustDocument{Version: NodeTrustFormat2, Members: []nodeTrustDocumentItem{}}
	for _, m := range t.Members {
		doc.Members = append(doc.Members, nodeTrustDocumentItem{Role: m.Role, CertificatePEM: string(m.PEM())})
	}
	b, _ := json.Marshal(doc)
	return b
}

// Member returns the member with the given SPKI identity.
func (t *NodeTrust) Member(spki [32]byte) (NodeTrustMember, bool) {
	for _, m := range t.Members {
		if m.ID.SPKISHA256 == spki {
			return m, true
		}
	}
	return NodeTrustMember{}, false
}

// ActiveFor returns the active member whose certificate DER equals the first
// PEM block of caPEM: the CA a control plane names as the issuer of a new
// node certificate.
func (t *NodeTrust) ActiveFor(caPEM []byte) (NodeTrustMember, bool) {
	block, _ := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return NodeTrustMember{}, false
	}
	for _, m := range t.Members {
		if m.Role == NodeTrustActive && bytes.Equal(m.Certificate.Raw, block.Bytes) {
			return m, true
		}
	}
	return NodeTrustMember{}, false
}

// IssuerOf returns the member whose key signed leaf, whatever its role.
// Members have distinct keys, so at most one matches.
func (t *NodeTrust) IssuerOf(leaf *x509.Certificate) (NodeTrustMember, bool) {
	if leaf == nil {
		return NodeTrustMember{}, false
	}
	for _, m := range t.Members {
		if leaf.CheckSignatureFrom(m.Certificate) == nil {
			return m, true
		}
	}
	return NodeTrustMember{}, false
}

// Node trust steps (INS-01 §7.3). Every change of an installed set is one of
// them; anything else is refused.
const (
	NodeTrustStepStage   = "stage"
	NodeTrustStepDemote  = "demote"
	NodeTrustStepDrop    = "drop"
	NodeTrustStepUnstage = "unstage"
)

// NodeTrustStepError is a typed refusal of a trust step.
type NodeTrustStepError struct{ Reason string }

func (e *NodeTrustStepError) Error() string { return "node trust step refused: " + e.Reason }

// Is matches two step refusals with the same reason.
func (e *NodeTrustStepError) Is(target error) bool {
	t, ok := target.(*NodeTrustStepError)
	return ok && t.Reason == e.Reason
}

func trustStepRefusal(reason string) error { return &NodeTrustStepError{Reason: reason} }

var (
	// ErrTrustStepShape: the new set is not the named step applied to the
	// old one.
	ErrTrustStepShape = trustStepRefusal("trust_step_shape")
	// ErrTrustInstalledIssuer: the step removes or demotes the CA that
	// issued the node's installed certificate.
	ErrTrustInstalledIssuer = trustStepRefusal("installed_issuer_required")
	// ErrTrustMemberReused: the step adds a CA that left the active role by
	// an earlier demote or drop, or promotes a recovery_only member.
	ErrTrustMemberReused = trustStepRefusal("trust_member_reused")
	// ErrTrustAddedNotValid: an added CA is not currently valid or cannot
	// cover a node certificate issued now.
	ErrTrustAddedNotValid = trustStepRefusal("trust_added_not_valid")
	// ErrTrustSetFull: stage on a set that already has two active members.
	ErrTrustSetFull = trustStepRefusal("trust_set_full")
	// ErrTrustStepUnknown: not one of the four steps.
	ErrTrustStepUnknown = trustStepRefusal("trust_step_unknown")
)

// NodeTrustStepCheck is the context of a step check.
type NodeTrustStepCheck struct {
	// InstalledIssuer is the SPKI identity of the CA that signed the node's
	// installed certificate, or nil when the node has none yet.
	InstalledIssuer *[32]byte
	// Removed lists SPKI identities that earlier demote or drop steps took
	// out of the active role. Only the node-local tool knows them.
	Removed [][32]byte
	// Now, when set, makes the check require an added CA to be valid at Now
	// and to cover a node certificate issued at Now. The agent's rebind
	// check leaves it zero: the tool checked it when it wrote the set.
	Now time.Time
}

// CheckNodeTrustStep checks that to is step applied to from:
//
//   - stage adds exactly one new active member and drops any recovery_only
//     member; the active members of from stay active;
//   - demote makes one active member recovery_only;
//   - drop removes one member, recovery_only or active;
//   - unstage removes one active member and may restore one recovery_only
//     member: it returns to the set before the latest stage (the tool picks
//     the exact bytes; the agent checks the shape).
//
// For every step the installed certificate's issuer must stay active, and
// no CA may come back to the active role after leaving it by demote or drop.
func CheckNodeTrustStep(step string, from, to *NodeTrust, c NodeTrustStepCheck) error {
	if from == nil || to == nil || from.check() != nil || to.check() != nil {
		return ErrTrustStepShape
	}
	role := func(t *NodeTrust, spki [32]byte) string {
		m, ok := t.Member(spki)
		if !ok {
			return ""
		}
		return m.Role
	}
	var added, removed, demoted, restored int
	var addedMember NodeTrustMember
	for _, m := range to.Members {
		if old, ok := from.Member(m.ID.SPKISHA256); ok && !bytes.Equal(old.Certificate.Raw, m.Certificate.Raw) {
			// The same key under another certificate is not the same member.
			return ErrTrustStepShape
		}
		switch was := role(from, m.ID.SPKISHA256); {
		case was == "":
			if m.Role == NodeTrustActive {
				added++
				addedMember = m
			} else {
				restored++
			}
		case was == m.Role:
		case was == NodeTrustActive && m.Role == NodeTrustRecoveryOnly:
			demoted++
		default:
			// recovery_only to active: a promotion.
			return ErrTrustMemberReused
		}
	}
	var removedActive, removedRecovery int
	for _, m := range from.Members {
		if role(to, m.ID.SPKISHA256) == "" {
			removed++
			if m.Role == NodeTrustActive {
				removedActive++
			} else {
				removedRecovery++
			}
		}
	}
	switch step {
	case NodeTrustStepStage:
		activeFrom := 0
		for _, m := range from.Members {
			if m.Role == NodeTrustActive {
				activeFrom++
			}
		}
		if activeFrom >= MaxNodeTrustMembers {
			return ErrTrustSetFull
		}
		if added != 1 || restored != 0 || demoted != 0 || removedActive != 0 {
			return ErrTrustStepShape
		}
		if slices.Contains(c.Removed, addedMember.ID.SPKISHA256) {
			return ErrTrustMemberReused
		}
		if !c.Now.IsZero() && (c.Now.Before(addedMember.Certificate.NotBefore) || !c.Now.Add(CertificateLifetime).Before(addedMember.Certificate.NotAfter)) {
			return ErrTrustAddedNotValid
		}
	case NodeTrustStepDemote:
		if demoted != 1 || added != 0 || restored != 0 || removed != 0 {
			return ErrTrustStepShape
		}
	case NodeTrustStepDrop:
		if removed != 1 || added != 0 || restored != 0 || demoted != 0 {
			return ErrTrustStepShape
		}
	case NodeTrustStepUnstage:
		if removedActive != 1 || removedRecovery != 0 || added != 0 || demoted != 0 || restored > 1 {
			return ErrTrustStepShape
		}
	default:
		return ErrTrustStepUnknown
	}
	if c.InstalledIssuer != nil && role(to, *c.InstalledIssuer) != NodeTrustActive {
		return ErrTrustInstalledIssuer
	}
	return nil
}

// NodeCATrustCapability is the heartbeat capability key of the node trust
// set report (INS-01 §7.5).
const NodeCATrustCapability = "node_ca_trust"

// NodeCATrustReportVersion is the report version this release writes and
// reads strictly.
const NodeCATrustReportVersion = 1

// NodeCATrustReport is the node's report of the trust set it loaded at open.
// It is only what the node agent says: a false report makes only its own
// node fail closed at cut-over.
type NodeCATrustReport struct {
	Version   int                     `json:"version"`
	SetSHA256 string                  `json:"set_sha256"`
	Members   []NodeCATrustReportItem `json:"members"`
	// InstalledIssuerSPKISHA256 is "" when the node has no certificate yet.
	InstalledIssuerSPKISHA256 string `json:"installed_issuer_spki_sha256"`
}

// NodeCATrustReportItem is one member of a report.
type NodeCATrustReportItem struct {
	SPKISHA256 string `json:"spki_sha256"`
	CertSHA256 string `json:"cert_sha256"`
	Role       string `json:"role"`
}

// Report builds the heartbeat report of a set whose file hashes to
// setSHA256. Members are sorted by SPKI identity.
func (t *NodeTrust) Report(setSHA256 [32]byte, installedIssuer *[32]byte) NodeCATrustReport {
	r := NodeCATrustReport{Version: NodeCATrustReportVersion, SetSHA256: hex.EncodeToString(setSHA256[:]), Members: []NodeCATrustReportItem{}}
	for _, m := range t.Members {
		r.Members = append(r.Members, NodeCATrustReportItem{SPKISHA256: hex.EncodeToString(m.ID.SPKISHA256[:]), CertSHA256: hex.EncodeToString(m.ID.CertSHA256[:]), Role: m.Role})
	}
	slices.SortFunc(r.Members, func(a, b NodeCATrustReportItem) int { return bytes.Compare([]byte(a.SPKISHA256), []byte(b.SPKISHA256)) })
	if installedIssuer != nil {
		r.InstalledIssuerSPKISHA256 = hex.EncodeToString(installedIssuer[:])
	}
	return r
}

func hex64(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
}

// ErrUnknownNodeCATrustReport: the report names a version this release does
// not read. The control plane stores it and counts the node as not staged.
var ErrUnknownNodeCATrustReport = errors.New("unknown node CA trust report version")

// ParseNodeCATrustReport reads a heartbeat report. A report of a known
// version is checked strictly (an error refuses the heartbeat); a report of
// another version returns ErrUnknownNodeCATrustReport.
func ParseNodeCATrustReport(raw []byte) (NodeCATrustReport, error) {
	var probe struct {
		Version json.RawMessage `json:"version"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return NodeCATrustReport{}, errors.New("invalid node CA trust report")
	}
	var version int
	if json.Unmarshal(probe.Version, &version) != nil {
		return NodeCATrustReport{}, errors.New("invalid node CA trust report version")
	}
	if version != NodeCATrustReportVersion {
		return NodeCATrustReport{}, ErrUnknownNodeCATrustReport
	}
	var r NodeCATrustReport
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(&struct{}{}) != io.EOF || r.Members == nil {
		return NodeCATrustReport{}, errors.New("invalid node CA trust report")
	}
	if !hex64(r.SetSHA256) || len(r.Members) == 0 || len(r.Members) > MaxNodeTrustMembers || (r.InstalledIssuerSPKISHA256 != "" && !hex64(r.InstalledIssuerSPKISHA256)) {
		return NodeCATrustReport{}, errors.New("invalid node CA trust report")
	}
	for i, m := range r.Members {
		if !hex64(m.SPKISHA256) || !hex64(m.CertSHA256) || (m.Role != NodeTrustActive && m.Role != NodeTrustRecoveryOnly) || (i > 0 && r.Members[i-1].SPKISHA256 >= m.SPKISHA256) {
			return NodeCATrustReport{}, errors.New("invalid node CA trust report")
		}
	}
	return r, nil
}

// Trusts reports whether the report lists the CA as an active member, by
// both its certificate and its key.
func (r NodeCATrustReport) Trusts(id CAIdentity) bool {
	for _, m := range r.Members {
		if m.Role == NodeTrustActive && m.SPKISHA256 == hex.EncodeToString(id.SPKISHA256[:]) && m.CertSHA256 == hex.EncodeToString(id.CertSHA256[:]) {
			return true
		}
	}
	return false
}
