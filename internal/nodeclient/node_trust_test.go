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
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// OPS-05 K3 (docs/design/authority-key-rotation.md §2.4, §2.5; INS-01
// §7.3): the node trust set, its node-local staging and the agent's rebind.

const trustNodeID = "0123456789abcdef0123456789abcdef"

type trustCA struct {
	pem, key []byte
	issuer   *nodepki.Issuer
	id       nodepki.CAIdentity
}

func newTrustCA(t *testing.T) trustCA {
	t.Helper()
	ca, key, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.NewIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := nodepki.IdentityOf(issuer.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	return trustCA{pem: ca, key: key, issuer: issuer, id: id}
}

func (ca trustCA) spki() string { return hex.EncodeToString(ca.id.SPKISHA256[:]) }

type trustNode struct {
	cfg Config
	dir string
}

// newTrustNode installs an enrolled node whose node-ca.pem is nodeCA and
// whose certificate the first CA issued.
func newTrustNode(t *testing.T, nodeCA []byte, issuer trustCA) trustNode {
	t.Helper()
	dir := t.TempDir()
	server := newTrustCA(t)
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, data, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	cfg := Config{ServerURL: "https://127.0.0.1:18444", ServerCAFile: write("server-ca.pem", server.pem), NodeCAFile: write("node-ca.pem", nodeCA), TicketFile: write("ticket", []byte("ticket")), StateDirectory: filepath.Join(dir, "state")}
	c, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	installLeaf(t, c, issuer)
	return trustNode{cfg: cfg, dir: dir}
}

// installLeaf issues a certificate for the node's key under ca and saves it
// as the installed identity, as a rotation would.
func installLeaf(t *testing.T, c *Client, ca trustCA) {
	t.Helper()
	csr, err := nodepki.ParseCSR(c.state.CSRPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _, err := ca.issuer.Issue(csr, trustNodeID, "lab")
	if err != nil {
		t.Fatal(err)
	}
	c.state.NodeID, c.state.CertificatePEM = trustNodeID, leaf
	if err = c.save(); err != nil {
		t.Fatal(err)
	}
}

func (n trustNode) request(step string) TrustStageRequest {
	return TrustStageRequest{NodeCAFile: n.cfg.NodeCAFile, StateDirectory: n.cfg.StateDirectory, Step: step, Now: time.Now()}
}

func (n trustNode) apply(t *testing.T, req TrustStageRequest) TrustStagePlan {
	t.Helper()
	p, err := TrustStagePlanFor(req)
	if err != nil {
		t.Fatalf("%s plan: %v", req.Step, err)
	}
	applied, err := TrustStageApply(req, p.ToSHA256)
	if err != nil {
		t.Fatalf("%s apply: %v", req.Step, err)
	}
	return applied
}

func (n trustNode) open(t *testing.T) *Client {
	t.Helper()
	c, err := Open(n.cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return c
}

func (n trustNode) refusesOpen(t *testing.T, why string) {
	t.Helper()
	c, err := Open(n.cfg)
	if err == nil {
		c.Close()
		t.Fatalf("%s: opened", why)
	}
	if err.Error() != "node state trust mismatch" {
		t.Fatalf("%s: %v", why, err)
	}
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func boundHash(t *testing.T, n trustNode) string {
	t.Helper()
	var s state
	if err := json.Unmarshal(readFile(t, filepath.Join(n.cfg.StateDirectory, "identity.json")), &s); err != nil {
		t.Fatal(err)
	}
	return s.NodeCAHash
}

func stageRequest(n trustNode, ca trustCA) TrustStageRequest {
	r := n.request(nodepki.NodeTrustStepStage)
	r.CAPEM = ca.pem
	return r
}

func memberRequest(n trustNode, step string, ca trustCA) TrustStageRequest {
	r := n.request(step)
	r.SPKISHA256 = ca.spki()
	return r
}

// stage adds the successor; the agent binds it only at its next open, and
// then accepts a certificate under either active member, each verified under
// that member alone, and reports the set.
func TestNodeTrustStageRebindAndReport(t *testing.T) {
	c1, c2 := newTrustCA(t), newTrustCA(t)
	n := newTrustNode(t, c1.pem, c1)
	original := readFile(t, n.cfg.NodeCAFile)
	bound := boundHash(t, n)

	plan, err := TrustStagePlanFor(stageRequest(n, c2))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readFile(t, n.cfg.NodeCAFile), original) || plan.FromSHA256 != bound || len(plan.Members) != 2 || plan.InstalledIssuer != c1.spki() || plan.AlreadyApplied {
		t.Fatalf("plan %+v", plan)
	}
	if _, err = os.Stat(filepath.Join(n.cfg.StateDirectory, NodeCARebindFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("plan wrote a record")
	}
	if _, err = TrustStageApply(stageRequest(n, c2), bound); !errors.Is(err, ErrTrustStagePlanChanged) {
		t.Fatalf("apply with another hash: %v", err)
	}
	n.apply(t, stageRequest(n, c2))
	if sha256Hex(readFile(t, n.cfg.NodeCAFile)) != plan.ToSHA256 || boundHash(t, n) != bound {
		t.Fatal("apply wrote the wrong file or the agent state")
	}
	// Before the agent binds it: the same apply is a no-op, another step is
	// refused.
	again, err := TrustStagePlanFor(stageRequest(n, c2))
	if err != nil || !again.AlreadyApplied || again.ToSHA256 != plan.ToSHA256 {
		t.Fatalf("replay before rebind %+v %v", again, err)
	}
	if _, err = TrustStageApply(stageRequest(n, c2), plan.ToSHA256); err != nil {
		t.Fatalf("replayed apply: %v", err)
	}
	if _, err = TrustStagePlanFor(memberRequest(n, nodepki.NodeTrustStepDemote, c1)); !errors.Is(err, ErrTrustStagePending) {
		t.Fatalf("second step before rebind: %v", err)
	}

	c := n.open(t)
	if boundHash(t, n) != plan.ToSHA256 || len(c.trust.Members) != 2 {
		c.Close()
		t.Fatal("agent did not bind the staged set")
	}
	report := c.nodeCATrustReport(c.state.CertificatePEM)
	if report.Version != 1 || report.SetSHA256 != plan.ToSHA256 || report.InstalledIssuerSPKISHA256 != c1.spki() || !report.Trusts(c1.id) || !report.Trusts(c2.id) {
		c.Close()
		t.Fatalf("report %+v", report)
	}
	raw, _ := json.Marshal(report)
	if parsed, err := nodepki.ParseNodeCATrustReport(raw); err != nil || !parsed.Trusts(c2.id) {
		c.Close()
		t.Fatalf("report does not parse: %v", err)
	}
	if err = c.EnsureEnrolled(context.Background()); err != nil {
		c.Close()
		t.Fatalf("installed C1 identity refused after stage: %v", err)
	}
	csr, _ := nodepki.ParseCSR(c.state.CSRPEM)
	under2, _, _ := c2.issuer.Issue(csr, trustNodeID, "lab")
	if err = c.validateIssued(issuedIdentity{NodeID: trustNodeID, CertificatePEM: string(under2), CAPEM: string(c2.pem)}, c.state.KeyPEM); err != nil {
		c.Close()
		t.Fatalf("C2 certificate refused: %v", err)
	}
	// The root is the named member only: a C2 certificate presented with C1
	// as its CA does not verify, although C2 is in the set.
	if err = c.validateIssued(issuedIdentity{NodeID: trustNodeID, CertificatePEM: string(under2), CAPEM: string(c1.pem)}, c.state.KeyPEM); err == nil || err.Error() != "untrusted issued certificate" {
		c.Close()
		t.Fatalf("C2 certificate under C1: %v", err)
	}
	c.Close()

	// Drift is still refused: other bytes without a record, and the
	// original bytes again (the record now names the staged hash as bound).
	staged := readFile(t, n.cfg.NodeCAFile)
	parsed, err := nodepki.ParseNodeTrust(staged)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Members[0], parsed.Members[1] = parsed.Members[1], parsed.Members[0]
	for name, data := range map[string][]byte{"same set, other order": parsed.Encode(), "original file": original} {
		if err = os.WriteFile(n.cfg.NodeCAFile, data, 0600); err != nil {
			t.Fatal(err)
		}
		n.refusesOpen(t, name)
		if _, err = TrustStagePlanFor(stageRequest(n, newTrustCA(t))); !errors.Is(err, ErrTrustStageDrift) {
			t.Fatalf("%s: plan %v", name, err)
		}
	}
	if err = os.WriteFile(n.cfg.NodeCAFile, staged, 0600); err != nil {
		t.Fatal(err)
	}
	n.open(t).Close()
}

// demote and drop move the old CA out; it never comes back, the installed
// certificate's issuer can be neither demoted nor dropped, and a
// recovery_only member verifies only an expired predecessor.
func TestNodeTrustStepsOnNode(t *testing.T) {
	c1, c2 := newTrustCA(t), newTrustCA(t)
	n := newTrustNode(t, c1.pem, c1)
	n.apply(t, stageRequest(n, c2))
	c := n.open(t)
	// Demoting the installed certificate's issuer is refused.
	c.Close()
	if _, err := TrustStagePlanFor(memberRequest(n, nodepki.NodeTrustStepDemote, c1)); !errors.Is(err, nodepki.ErrTrustInstalledIssuer) {
		t.Fatalf("demote issuer: %v", err)
	}
	c = n.open(t)
	installLeaf(t, c, c2) // the node rotated under C2
	expired := expiredLeaf(t, c, c1)
	c.Close()
	if _, err := TrustStagePlanFor(memberRequest(n, nodepki.NodeTrustStepDemote, c2)); !errors.Is(err, nodepki.ErrTrustInstalledIssuer) {
		t.Fatalf("demote new issuer: %v", err)
	}
	if _, err := TrustStagePlanFor(memberRequest(n, nodepki.NodeTrustStepDrop, c2)); !errors.Is(err, nodepki.ErrTrustInstalledIssuer) {
		t.Fatalf("drop issuer: %v", err)
	}
	if _, err := TrustStagePlanFor(stageRequest(n, newTrustCA(t))); !errors.Is(err, nodepki.ErrTrustSetFull) {
		t.Fatalf("third CA: %v", err)
	}
	demoted := n.apply(t, memberRequest(n, nodepki.NodeTrustStepDemote, c1))
	if len(demoted.Removed) != 1 || demoted.Removed[0] != c1.spki() {
		t.Fatalf("demote history %+v", demoted)
	}
	c = n.open(t)
	report := c.nodeCATrustReport(c.state.CertificatePEM)
	if report.Trusts(c1.id) || !report.Trusts(c2.id) || report.InstalledIssuerSPKISHA256 != c2.spki() {
		c.Close()
		t.Fatalf("report after demote %+v", report)
	}
	// recovery_only: never a new certificate, but the expired predecessor.
	csr, _ := nodepki.ParseCSR(c.state.CSRPEM)
	under1, _, _ := c1.issuer.Issue(csr, trustNodeID, "lab")
	if err := c.validateIssued(issuedIdentity{NodeID: trustNodeID, CertificatePEM: string(under1), CAPEM: string(c1.pem)}, c.state.KeyPEM); err == nil || err.Error() != "issuer pin mismatch" {
		c.Close()
		t.Fatalf("new certificate under recovery_only CA: %v", err)
	}
	if err := c.verifyRecoveryPredecessor(expired); err != nil {
		c.Close()
		t.Fatalf("expired C1 predecessor under recovery_only C1: %v", err)
	}
	if err := c.verifyRecoveryPredecessor(expiredLeaf(t, c, newTrustCA(t))); err == nil {
		c.Close()
		t.Fatal("predecessor of an unknown CA accepted")
	}
	c.Close()
	// Promoting C1 back is not a step: stage refuses a CA that left the
	// active role, before and after it is dropped.
	if _, err := TrustStagePlanFor(stageRequest(n, c1)); !errors.Is(err, nodepki.ErrTrustMemberReused) && !errors.Is(err, nodepki.ErrTrustStepShape) {
		t.Fatalf("stage of a demoted CA: %v", err)
	}
	n.apply(t, memberRequest(n, nodepki.NodeTrustStepDrop, c1))
	c = n.open(t)
	if len(c.trust.Members) != 1 || c.verifyRecoveryPredecessor(expired) == nil {
		c.Close()
		t.Fatal("dropped CA still verifies")
	}
	c.Close()
	if _, err := TrustStagePlanFor(stageRequest(n, c1)); !errors.Is(err, nodepki.ErrTrustMemberReused) {
		t.Fatalf("stage of a dropped CA: %v", err)
	}
	if _, err := TrustStagePlanFor(n.request(nodepki.NodeTrustStepUnstage)); !errors.Is(err, ErrTrustStageNoUnstage) {
		t.Fatalf("unstage after drop: %v", err)
	}
}

// expiredLeaf is an expired certificate for the node's key under ca.
func expiredLeaf(t *testing.T, c *Client, ca trustCA) []byte {
	t.Helper()
	csr, err := nodepki.ParseCSR(c.state.CSRPEM)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode(ca.key)
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("spiffe://agents-cloud/nodes/" + trustNodeID)
	now := time.Now()
	// Inside the CA's validity (recovery verifies at the leaf's NotAfter),
	// and already expired.
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), NotBefore: ca.issuer.NotBefore(), NotAfter: now.Add(-time.Second), URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.issuer.Certificate(), csr.PublicKey, key.(crypto.Signer))
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// unstage returns byte for byte to the set before the latest stage, once.
func TestNodeTrustUnstage(t *testing.T) {
	c1, c2 := newTrustCA(t), newTrustCA(t)
	n := newTrustNode(t, c1.pem, c1)
	original := readFile(t, n.cfg.NodeCAFile)
	if _, err := TrustStagePlanFor(n.request(nodepki.NodeTrustStepUnstage)); !errors.Is(err, ErrTrustStageNoUnstage) {
		t.Fatalf("unstage without stage: %v", err)
	}
	n.apply(t, stageRequest(n, c2))
	// Not before the agent bound the stage.
	if _, err := TrustStagePlanFor(n.request(nodepki.NodeTrustStepUnstage)); !errors.Is(err, ErrTrustStagePending) {
		t.Fatalf("unstage before rebind: %v", err)
	}
	n.open(t).Close()
	n.apply(t, n.request(nodepki.NodeTrustStepUnstage))
	if !bytes.Equal(readFile(t, n.cfg.NodeCAFile), original) {
		t.Fatal("unstage did not restore the original bytes")
	}
	c := n.open(t)
	if len(c.trust.Members) != 1 || c.trust.Format != 1 || boundHash(t, n) != sha256Hex(original) {
		c.Close()
		t.Fatal("unstaged set not bound")
	}
	c.Close()
	if _, err := TrustStagePlanFor(n.request(nodepki.NodeTrustStepUnstage)); !errors.Is(err, ErrTrustStageNoUnstage) {
		t.Fatalf("second unstage: %v", err)
	}
	// An unstaged CA may be staged again.
	n.apply(t, stageRequest(n, c2))
	n.open(t).Close()
}

// The rebind accepts only a record that names exactly the bound hash and the
// file's hash, carries the old set, and whose step holds; anything else is
// drift.
func TestNodeTrustRebindRefusals(t *testing.T) {
	c1, c2 := newTrustCA(t), newTrustCA(t)
	n := newTrustNode(t, c1.pem, c1)
	original := readFile(t, n.cfg.NodeCAFile)
	bound := sha256Hex(original)
	set := func(members ...any) []byte {
		ts := &nodepki.NodeTrust{Format: 2}
		for i := 0; i < len(members); i += 2 {
			ca := members[i+1].(trustCA)
			ts.Members = append(ts.Members, nodepki.NodeTrustMember{Role: members[i].(string), Certificate: ca.issuer.Certificate(), ID: ca.id})
		}
		return ts.Encode()
	}
	writeRecord := func(r NodeCARebind) {
		raw, _ := json.Marshal(r)
		if err := os.WriteFile(filepath.Join(n.cfg.StateDirectory, NodeCARebindFile), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	staged := set("active", c1, "active", c2)
	for _, tc := range []struct {
		name string
		file []byte
		rec  NodeCARebind
	}{
		{"no record", staged, NodeCARebind{}},
		{"wrong from", staged, NodeCARebind{Version: 1, Step: "stage", FromSHA256: sha256Hex(staged), ToSHA256: sha256Hex(staged), FromSet: original, Removed: []string{}}},
		// The same one-CA set in other bytes: everything holds except that
		// the record's from is not the bound hash.
		{"from not the bound hash", staged, NodeCARebind{Version: 1, Step: "stage", FromSHA256: sha256Hex(append(append([]byte(nil), original...), '\n')), ToSHA256: sha256Hex(staged), FromSet: append(append([]byte(nil), original...), '\n'), Removed: []string{}}},
		{"wrong to", staged, NodeCARebind{Version: 1, Step: "stage", FromSHA256: bound, ToSHA256: bound, FromSet: original, Removed: []string{}}},
		{"from set does not hash", staged, NodeCARebind{Version: 1, Step: "stage", FromSHA256: bound, ToSHA256: sha256Hex(staged), FromSet: c2.pem, Removed: []string{}}},
		// The same CA in other bytes: the step would hold, but from_set is
		// not the bound file.
		{"from set is other bytes", staged, NodeCARebind{Version: 1, Step: "stage", FromSHA256: bound, ToSHA256: sha256Hex(staged), FromSet: append(append([]byte(nil), original...), '\n'), Removed: []string{}}},
		{"step does not hold", staged, NodeCARebind{Version: 1, Step: "demote", FromSHA256: bound, ToSHA256: sha256Hex(staged), FromSet: original, Removed: []string{}}},
		{"two added", set("active", c1, "active", c2), NodeCARebind{Version: 2, Step: "stage", FromSHA256: bound, ToSHA256: sha256Hex(staged), FromSet: original, Removed: []string{}}},
	} {
		os.Remove(filepath.Join(n.cfg.StateDirectory, NodeCARebindFile))
		if tc.rec.Version != 0 {
			writeRecord(tc.rec)
		}
		if err := os.WriteFile(n.cfg.NodeCAFile, tc.file, 0600); err != nil {
			t.Fatal(err)
		}
		n.refusesOpen(t, tc.name)
		if boundHash(t, n) != bound {
			t.Fatalf("%s: binding changed", tc.name)
		}
	}
	// The matching record binds.
	writeRecord(NodeCARebind{Version: 1, Step: "stage", FromSHA256: bound, ToSHA256: sha256Hex(staged), FromSet: original, Removed: []string{}})
	n.open(t).Close()
	if boundHash(t, n) != sha256Hex(staged) {
		t.Fatal("matching record did not bind")
	}
}

// Enrollment with a format 2 set accepts a certificate only under an active
// member, verified under that member alone.
func TestNodeTrustEnrollmentUsesActiveMember(t *testing.T) {
	c1, c2 := newTrustCA(t), newTrustCA(t)
	set := &nodepki.NodeTrust{Format: 2, Members: []nodepki.NodeTrustMember{
		{Role: nodepki.NodeTrustActive, Certificate: c1.issuer.Certificate(), ID: c1.id},
		{Role: nodepki.NodeTrustRecoveryOnly, Certificate: c2.issuer.Certificate(), ID: c2.id},
	}}
	for _, tc := range []struct {
		name     string
		signer   trustCA
		returned []byte
		want     string
	}{
		{"recovery_only CA named", c2, c2.pem, "node issuer pin mismatch"},
		{"leaf of another member", c2, c1.pem, "issued certificate is not trusted"},
		{"active member", c1, c1.pem, ""},
	} {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var input map[string]string
			if json.NewDecoder(r.Body).Decode(&input) != nil {
				http.Error(w, "bad", 400)
				return
			}
			csr, _ := nodepki.ParseCSR([]byte(input["csr_pem"]))
			cert, _, e := tc.signer.issuer.Issue(csr, trustNodeID, "lab")
			if e != nil {
				http.Error(w, "bad", 500)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"node_id": trustNodeID, "pool": "lab", "certificate_pem": string(cert), "ca_pem": string(tc.returned), "expires_at": time.Now().Add(time.Hour)})
		})
		server := httptest.NewUnstartedServer(handler)
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		server.StartTLS()
		dir := t.TempDir()
		write := func(name string, data []byte) string {
			p := filepath.Join(dir, name)
			if e := os.WriteFile(p, data, 0600); e != nil {
				t.Fatal(e)
			}
			return p
		}
		cfg := Config{ServerURL: server.URL, ServerCAFile: write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), NodeCAFile: write("node.pem", set.Encode()), TicketFile: write("ticket", []byte("test-ticket")), StateDirectory: filepath.Join(dir, "state")}
		c, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		err = c.Enroll(context.Background())
		c.Close()
		server.Close()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || err.Error() != tc.want) {
			t.Fatalf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

// A node-ca.pem that is neither format may not open at all, and the format 2
// document has no PEM block a pre-K3 agent could read.
func TestNodeTrustFileFormats(t *testing.T) {
	c1 := newTrustCA(t)
	two := append(append([]byte(nil), c1.pem...), newTrustCA(t).pem...)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, data, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	cfg := Config{ServerURL: "https://127.0.0.1:18444", ServerCAFile: write("server.pem", newTrustCA(t).pem), NodeCAFile: write("node.pem", two), TicketFile: write("ticket", []byte("t")), StateDirectory: filepath.Join(dir, "state")}
	if c, err := Open(cfg); err == nil || err.Error() != "invalid node CA trust set" {
		if c != nil {
			c.Close()
		}
		t.Fatalf("two-block format 1 file: %v", err)
	}
	if _, err := os.Stat(cfg.StateDirectory + "/identity.json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refused file created an identity")
	}
	set := &nodepki.NodeTrust{Format: 2, Members: []nodepki.NodeTrustMember{{Role: nodepki.NodeTrustActive, Certificate: c1.issuer.Certificate(), ID: c1.id}}}
	if b, _ := pem.Decode(set.Encode()); b != nil {
		t.Fatal("format 2 document holds a PEM block")
	}
	h := sha256.Sum256(set.Encode())
	if r := set.Report(h, nil); r.InstalledIssuerSPKISHA256 != "" || len(r.Members) != 1 {
		t.Fatalf("report %+v", r)
	}
}

// Each heartbeat carries the node_ca_trust report of the set loaded at open,
// in the form the control plane reads strictly.
func TestHeartbeatReportsNodeCATrust(t *testing.T) {
	cp := newRevocationCP(t)
	var mu sync.Mutex
	var reports []json.RawMessage
	cp.set(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Sequence     int64                      `json:"sequence"`
			Capabilities map[string]json.RawMessage `json:"capabilities"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		mu.Lock()
		reports = append(reports, in.Capabilities[nodepki.NodeCATrustCapability])
		mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"id": revokedTestNode, "state": "Validating", "sequence": in.Sequence})
	})
	c := cp.enrolled(t)
	if e := c.Heartbeat(context.Background()); e != nil {
		t.Fatal(e)
	}
	if len(reports) != 1 || reports[0] == nil {
		t.Fatalf("no node_ca_trust report: %v", reports)
	}
	r, err := nodepki.ParseNodeCATrustReport(reports[0])
	if err != nil {
		t.Fatalf("control plane reader refuses the report: %v", err)
	}
	h := sha256.Sum256(c.nodeCA)
	issuer, _ := InstalledIssuer(c.trust, c.state.CertificatePEM)
	if r.SetSHA256 != hex.EncodeToString(h[:]) || len(r.Members) != 1 || r.Members[0].Role != nodepki.NodeTrustActive || issuer == nil || r.InstalledIssuerSPKISHA256 != hex.EncodeToString(issuer[:]) || !r.Trusts(c.trust.Members[0].ID) {
		t.Fatalf("report %+v", r)
	}
}

// The tool reads only private regular files, and explains a changed file
// only by a record whose from_set hashes to the bound hash: the same CA in
// other bytes is drift, even when the step would reproduce the file.
func TestNodeTrustStageInputChecks(t *testing.T) {
	c1, c2 := newTrustCA(t), newTrustCA(t)
	n := newTrustNode(t, c1.pem, c1)
	original := readFile(t, n.cfg.NodeCAFile)
	if err := os.Chmod(n.cfg.NodeCAFile, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustStagePlanFor(stageRequest(n, c2)); err == nil {
		t.Fatal("group-readable node-ca.pem accepted")
	}
	if err := os.Chmod(n.cfg.NodeCAFile, 0600); err != nil {
		t.Fatal(err)
	}
	staged := &nodepki.NodeTrust{Format: 2, Members: []nodepki.NodeTrustMember{
		{Role: nodepki.NodeTrustActive, Certificate: c1.issuer.Certificate(), ID: c1.id},
		{Role: nodepki.NodeTrustActive, Certificate: c2.issuer.Certificate(), ID: c2.id},
	}}
	stagedBytes := staged.Encode()
	other := append(append([]byte(nil), original...), '\n')
	raw, _ := json.Marshal(NodeCARebind{Version: 1, Step: nodepki.NodeTrustStepStage, FromSHA256: sha256Hex(original), ToSHA256: sha256Hex(stagedBytes), FromSet: other, Removed: []string{}})
	if err := os.WriteFile(filepath.Join(n.cfg.StateDirectory, NodeCARebindFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(n.cfg.NodeCAFile, stagedBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustStagePlanFor(stageRequest(n, c2)); !errors.Is(err, ErrTrustStageDrift) {
		t.Fatalf("record whose from_set is other bytes: %v", err)
	}
}

// Dropping an active CA (OPS-05 §5.2, a compromised CA) records it as having
// left the active role, so it cannot be staged again.
func TestNodeTrustDropActiveIsFinal(t *testing.T) {
	c1, c2 := newTrustCA(t), newTrustCA(t)
	n := newTrustNode(t, c1.pem, c1)
	n.apply(t, stageRequest(n, c2))
	c := n.open(t)
	installLeaf(t, c, c2)
	c.Close()
	dropped := n.apply(t, memberRequest(n, nodepki.NodeTrustStepDrop, c1))
	if len(dropped.Removed) != 1 || dropped.Removed[0] != c1.spki() {
		t.Fatalf("drop history %+v", dropped)
	}
	n.open(t).Close()
	if _, err := TrustStagePlanFor(stageRequest(n, c1)); !errors.Is(err, nodepki.ErrTrustMemberReused) {
		t.Fatalf("stage of a dropped active CA: %v", err)
	}
}
