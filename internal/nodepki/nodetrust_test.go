package nodepki

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// OPS-05 K3 (docs/design/authority-key-rotation.md §2.4, §2.5; INS-01
// §7.3, §7.5): the node trust set file, its steps and the heartbeat report.

type testCA struct {
	pem, key []byte
	cert     *x509.Certificate
	id       CAIdentity
}

func newTestCA(t *testing.T, notAfter ...time.Time) testCA {
	t.Helper()
	certPEM, keyPEM, err := CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(notAfter) > 0 {
		certPEM = resignTestCA(t, certPEM, keyPEM, notAfter[0])
	}
	cert, err := ParseCA(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	id, err := IdentityOf(cert)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{pem: certPEM, key: keyPEM, cert: cert, id: id}
}

// resignTestCA issues another self-signed certificate for the same key.
func resignTestCA(t *testing.T, certPEM, keyPEM []byte, notAfter time.Time) []byte {
	t.Helper()
	b, _ := pem.Decode(certPEM)
	old, _ := x509.ParseCertificate(b.Bytes)
	kb, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signer := key.(crypto.Signer)
	tmpl := &x509.Certificate{SerialNumber: new(big.Int).Add(old.SerialNumber, big.NewInt(1)), Subject: old.Subject, NotBefore: old.NotBefore, NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: old.KeyUsage}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func set(members ...any) *NodeTrust {
	t := &NodeTrust{Format: NodeTrustFormat2}
	for i := 0; i < len(members); i += 2 {
		ca := members[i+1].(testCA)
		t.Members = append(t.Members, NodeTrustMember{Role: members[i].(string), Certificate: ca.cert, ID: ca.id})
	}
	return t
}

func TestParseNodeTrustFormats(t *testing.T) {
	c1, c2 := newTestCA(t), newTestCA(t)
	// Format 1: one block, white space after it allowed.
	for _, raw := range [][]byte{c1.pem, append(append([]byte(nil), c1.pem...), "\n\n"...)} {
		got, err := ParseNodeTrust(raw)
		if err != nil || got.Format != 1 || len(got.Members) != 1 || got.Members[0].Role != NodeTrustActive || got.Members[0].ID != c1.id {
			t.Fatalf("format 1: %+v %v", got, err)
		}
	}
	// Format 2 round-trips, and has no PEM block a pre-K3 agent could read.
	doc := set("active", c1, "recovery_only", c2).Encode()
	if b, _ := pem.Decode(doc); b != nil {
		t.Fatal("format 2 holds a PEM block")
	}
	got, err := ParseNodeTrust(doc)
	if err != nil || got.Format != 2 || len(got.Members) != 2 || got.Members[1].Role != NodeTrustRecoveryOnly || got.Members[1].ID != c2.id || !bytes.Equal(got.Encode(), doc) {
		t.Fatalf("format 2: %+v %v", got, err)
	}
	if _, err = ParseNodeTrust(append([]byte("  \n"), set("active", c1).Encode()...)); err == nil {
		t.Fatal("non-canonical (leading space) format 2 accepted")
	}
	var generic map[string]any
	_ = json.Unmarshal(doc, &generic)
	indented, _ := json.MarshalIndent(generic, "", " ")
	resigned := resignTestCA(t, c1.pem, c1.key, c1.cert.NotAfter.Add(time.Hour))
	notCA := strings.Replace(string(set("active", c1).Encode()), "active", "active", 1)
	for name, raw := range map[string][]byte{
		"empty":                {},
		"two blocks":           append(append([]byte(nil), c1.pem...), c2.pem...),
		"key block":            c1.key,
		"garbage":              []byte("not a trust set"),
		"indented":             indented,
		"unknown field":        []byte(strings.Replace(string(doc), `{"version":2,`, `{"version":2,"x":1,`, 1)),
		"version 3":            []byte(strings.Replace(string(doc), `"version":2`, `"version":3`, 1)),
		"unknown role":         []byte(strings.Replace(string(doc), `"recovery_only"`, `"verify_only"`, 1)),
		"no member":            []byte(`{"version":2,"members":[]}`),
		"three members":        set("active", c1, "active", c2, "active", newTestCA(t)).Encode(),
		"no active member":     set("recovery_only", c1).Encode(),
		"same key twice":       set("active", c1, "recovery_only", newTestCAFrom(t, resigned)).Encode(),
		"trailing document":    append(append([]byte(nil), doc...), doc...),
		"oversized":            bytes.Repeat([]byte(" "), MaxPEMBytes+1),
		"member not canonical": []byte(strings.Replace(notCA, `\n-----END`, `\n\n-----END`, 1)),
	} {
		if _, err := ParseNodeTrust(raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func newTestCAFrom(t *testing.T, certPEM []byte) testCA {
	t.Helper()
	cert, err := ParseCA(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := IdentityOf(cert)
	return testCA{pem: certPEM, cert: cert, id: id}
}

func TestNodeTrustActiveForAndIssuerOf(t *testing.T) {
	c1, c2, c3 := newTestCA(t), newTestCA(t), newTestCA(t)
	s := set("active", c1, "recovery_only", c2)
	if m, ok := s.ActiveFor(c1.pem); !ok || m.ID != c1.id {
		t.Fatal("active member not found")
	}
	resigned := resignTestCA(t, c1.pem, c1.key, c1.cert.NotAfter.Add(time.Hour))
	for name, p := range map[string][]byte{"recovery_only": c2.pem, "unknown": c3.pem, "re-signed active": resigned, "garbage": []byte("x")} {
		if _, ok := s.ActiveFor(p); ok {
			t.Errorf("%s named as active", name)
		}
	}
	issuer, err := NewIssuer(c2.pem, c2.key)
	if err != nil {
		t.Fatal(err)
	}
	_, csrPEM, _ := GenerateAgentCSR()
	csr, _ := ParseCSR(csrPEM)
	leafPEM, _, err := issuer.Issue(csr, "0123456789abcdef0123456789abcdef", "lab")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(leafPEM)
	leaf, _ := x509.ParseCertificate(b.Bytes)
	if m, ok := s.IssuerOf(leaf); !ok || m.ID != c2.id || m.Role != NodeTrustRecoveryOnly {
		t.Fatal("issuer of a recovery_only member's leaf")
	}
	if _, ok := set("active", c1).IssuerOf(leaf); ok {
		t.Fatal("issuer outside the set")
	}
}

func TestCheckNodeTrustStep(t *testing.T) {
	c1, c2, c3 := newTestCA(t), newTestCA(t), newTestCA(t)
	short := newTestCA(t, time.Now().Add(30*time.Minute))
	resigned2 := newTestCAFrom(t, resignTestCA(t, c2.pem, c2.key, c2.cert.NotAfter.Add(time.Hour)))
	id1, id2 := c1.id.SPKISHA256, c2.id.SPKISHA256
	now := time.Now()
	for _, tc := range []struct {
		name     string
		step     string
		from, to *NodeTrust
		check    NodeTrustStepCheck
		want     error
	}{
		{"stage", "stage", set("active", c1), set("active", c1, "active", c2), NodeTrustStepCheck{InstalledIssuer: &id1, Now: now}, nil},
		{"stage drops recovery_only", "stage", set("active", c1, "recovery_only", c2), set("active", c1, "active", c3), NodeTrustStepCheck{InstalledIssuer: &id1, Now: now}, nil},
		{"stage two", "stage", set("active", c1), &NodeTrust{Members: append(set("active", c1).Members, set("active", c2, "active", c3).Members...)}, NodeTrustStepCheck{}, ErrTrustStepShape},
		{"stage replacing", "stage", set("active", c1), set("active", c2), NodeTrustStepCheck{}, ErrTrustStepShape},
		{"stage as recovery_only", "stage", set("active", c1), set("active", c1, "recovery_only", c2), NodeTrustStepCheck{}, ErrTrustStepShape},
		{"stage on a full set", "stage", set("active", c1, "active", c2), set("active", c1, "active", c3), NodeTrustStepCheck{}, ErrTrustSetFull},
		{"stage a removed CA", "stage", set("active", c1), set("active", c1, "active", c2), NodeTrustStepCheck{Removed: [][32]byte{id2}}, ErrTrustMemberReused},
		{"stage a CA that cannot cover a leaf", "stage", set("active", c1), set("active", c1, "active", short), NodeTrustStepCheck{Now: now}, ErrTrustAddedNotValid},
		{"stage a CA not yet valid", "stage", set("active", c1), set("active", c1, "active", c2), NodeTrustStepCheck{Now: c2.cert.NotBefore.Add(-time.Minute)}, ErrTrustAddedNotValid},
		{"promote", "stage", set("active", c1, "recovery_only", c2), set("active", c1, "active", c2), NodeTrustStepCheck{}, ErrTrustMemberReused},
		{"demote", "demote", set("active", c1, "active", c2), set("recovery_only", c1, "active", c2), NodeTrustStepCheck{InstalledIssuer: &id2}, nil},
		{"demote the issuer", "demote", set("active", c1, "active", c2), set("recovery_only", c1, "active", c2), NodeTrustStepCheck{InstalledIssuer: &id1}, ErrTrustInstalledIssuer},
		{"demote and add", "demote", set("active", c1, "active", c2), set("recovery_only", c1, "active", c3), NodeTrustStepCheck{}, ErrTrustStepShape},
		{"drop recovery_only", "drop", set("recovery_only", c1, "active", c2), set("active", c2), NodeTrustStepCheck{InstalledIssuer: &id2}, nil},
		{"drop active non-issuer", "drop", set("active", c1, "active", c2), set("active", c2), NodeTrustStepCheck{InstalledIssuer: &id2}, nil},
		{"drop the issuer", "drop", set("active", c1, "active", c2), set("active", c2), NodeTrustStepCheck{InstalledIssuer: &id1}, ErrTrustInstalledIssuer},
		{"drop two", "drop", set("active", c1, "active", c2), set("active", c3), NodeTrustStepCheck{}, ErrTrustStepShape},
		{"unstage", "unstage", set("active", c1, "active", c2), set("active", c1), NodeTrustStepCheck{InstalledIssuer: &id1}, nil},
		{"unstage restores recovery_only", "unstage", set("active", c1, "active", c3), set("active", c1, "recovery_only", c2), NodeTrustStepCheck{InstalledIssuer: &id1}, nil},
		{"unstage the issuer", "unstage", set("active", c1, "active", c2), set("active", c1), NodeTrustStepCheck{InstalledIssuer: &id2}, ErrTrustInstalledIssuer},
		{"same key, other certificate", "demote", set("active", c1, "active", c2), set("active", c1, "recovery_only", resigned2), NodeTrustStepCheck{}, ErrTrustStepShape},
		{"unknown step", "rewrite", set("active", c1), set("active", c1, "active", c2), NodeTrustStepCheck{}, ErrTrustStepUnknown},
		{"no active member", "demote", set("active", c1), set("recovery_only", c1), NodeTrustStepCheck{}, ErrTrustStepShape},
	} {
		err := CheckNodeTrustStep(tc.step, tc.from, tc.to, tc.check)
		if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestNodeCATrustReport(t *testing.T) {
	c1, c2 := newTestCA(t), newTestCA(t)
	s := set("active", c1, "recovery_only", c2)
	h := sha256.Sum256(s.Encode())
	r := s.Report(h, &c2.id.SPKISHA256)
	raw, _ := json.Marshal(r)
	got, err := ParseNodeCATrustReport(raw)
	if err != nil || got.SetSHA256 != hex.EncodeToString(h[:]) || got.InstalledIssuerSPKISHA256 != hex.EncodeToString(c2.id.SPKISHA256[:]) || len(got.Members) != 2 || got.Members[0].SPKISHA256 > got.Members[1].SPKISHA256 {
		t.Fatalf("report %+v %v", got, err)
	}
	if !got.Trusts(c1.id) || got.Trusts(c2.id) {
		t.Fatal("Trusts must mean an active member")
	}
	if got.Trusts(newTestCAFrom(t, resignTestCA(t, c1.pem, c1.key, c1.cert.NotAfter.Add(time.Hour))).id) {
		t.Fatal("a re-signed certificate of an active key is not the staged CA")
	}
	if _, err = ParseNodeCATrustReport([]byte(`{"version":2,"whatever":[1]}`)); !errors.Is(err, ErrUnknownNodeCATrustReport) {
		t.Fatalf("unknown version: %v", err)
	}
	swapped := r
	swapped.Members = []NodeCATrustReportItem{r.Members[1], r.Members[0]}
	bad := map[string]any{
		"no version":     map[string]any{"set_sha256": r.SetSHA256},
		"string version": map[string]any{"version": "1"},
		"no members":     NodeCATrustReport{Version: 1, SetSHA256: r.SetSHA256, Members: []NodeCATrustReportItem{}},
		"nil members":    map[string]any{"version": 1, "set_sha256": r.SetSHA256, "installed_issuer_spki_sha256": ""},
		"short set hash": NodeCATrustReport{Version: 1, SetSHA256: "ab", Members: r.Members},
		"unsorted":       swapped,
		"duplicate":      NodeCATrustReport{Version: 1, SetSHA256: r.SetSHA256, Members: []NodeCATrustReportItem{r.Members[0], r.Members[0]}},
		"bad role":       NodeCATrustReport{Version: 1, SetSHA256: r.SetSHA256, Members: []NodeCATrustReportItem{{SPKISHA256: r.Members[0].SPKISHA256, CertSHA256: r.Members[0].CertSHA256, Role: "verify_only"}}},
		"three members":  NodeCATrustReport{Version: 1, SetSHA256: r.SetSHA256, Members: append(append([]NodeCATrustReportItem{}, r.Members...), NodeCATrustReportItem{SPKISHA256: strings.Repeat("f", 64), CertSHA256: strings.Repeat("f", 64), Role: "active"})},
		"bad issuer":     NodeCATrustReport{Version: 1, SetSHA256: r.SetSHA256, Members: r.Members, InstalledIssuerSPKISHA256: "AB"},
		"unknown field":  map[string]any{"version": 1, "set_sha256": r.SetSHA256, "members": r.Members, "installed_issuer_spki_sha256": "", "x": 1},
		"not an object":  []int{1},
	}
	for name, v := range bad {
		raw, _ := json.Marshal(v)
		if _, err := ParseNodeCATrustReport(raw); err == nil || errors.Is(err, ErrUnknownNodeCATrustReport) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNodeTrustRequiresSingleUnambiguousCA(t *testing.T) {
	issuer, active := trustIssuer(t, time.Now())
	old := newTestCA(t)
	trust, err := ParseNodeTrust(active)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"issued leaf":           pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuedLeaf(t, issuer).Raw}),
		"header":                pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"role": "recovery_only"}, Bytes: issuer.Certificate().Raw}),
		"truncated predecessor": append([]byte("-----BEGIN CERTIFICATE-----\nincomplete\n"), active...),
		"extra member":          append(bytes.Clone(active), old.pem...),
		"leading garbage":       append([]byte("invalid\n"), active...),
		"oversized":             append(bytes.Clone(active), bytes.Repeat([]byte(" "), MaxPEMBytes)...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseNodeTrust(raw); err == nil {
				t.Error("invalid legacy trust accepted")
			}
			if _, ok := trust.ActiveFor(raw); ok {
				t.Error("ambiguous CA accepted for new issuance")
			}
		})
	}
}

func TestNodeCATrustReportRequiresCoherentMembers(t *testing.T) {
	old, active, unknown := newTestCA(t), newTestCA(t), newTestCA(t)
	trust := set(NodeTrustActive, active, NodeTrustRecoveryOnly, old)
	digest := sha256.Sum256(trust.Encode())
	for name, report := range map[string]NodeCATrustReport{
		"issuer outside set": trust.Report(digest, &unknown.id.SPKISHA256),
		"no active CA":       set(NodeTrustRecoveryOnly, old).Report(digest, nil),
	} {
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseNodeCATrustReport(raw); err == nil {
			t.Error(name, "accepted")
		}
	}
}

func TestNodeCATrustReportRejectsAmbiguousFields(t *testing.T) {
	old, successor := newTestCA(t), newTestCA(t)
	trust := set(NodeTrustActive, old, NodeTrustRecoveryOnly, successor)
	raw, err := json.Marshal(trust.Report(sha256.Sum256(trust.Encode()), &old.id.SPKISHA256))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"role alias":        {`"role":"recovery_only"`, `"ROLE":"active"`},
		"conflicting roles": {`"role":"recovery_only"`, `"role":"recovery_only","role":"active"`},
		"escaped duplicate": {`"role":"recovery_only"`, `"role":"recovery_only","r\u006fle":"active"`},
		"duplicate version": {`"version":1`, `"version":1,"version":2`},
		"null version":      {`"version":1`, `"version":null`},
		"version alias":     {`"version":1`, `"VERSION":1`},
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(string(raw), change[0], change[1], 1)
			if _, err := ParseNodeCATrustReport([]byte(bad)); err == nil || errors.Is(err, ErrUnknownNodeCATrustReport) {
				t.Fatalf("malformed report did not refuse heartbeat: %v", err)
			}
		})
	}
}
