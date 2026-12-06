package nodepki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testIssuer(t *testing.T) (*Issuer, time.Time) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	cert, key, err := CreateCA(now)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewIssuer(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, now
}
func TestIssueIgnoresRequestedIdentityAndVerifies(t *testing.T) {
	issuer, now := testIssuer(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("spiffe://evil/admin")
	raw, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "admin"}, DNSNames: []string{"evil.example"}, URIs: []*url.URL{uri}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: raw}))
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := issuer.issueAt(csr, "node-123", "pool", now)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "" || len(cert.DNSNames) != 0 || len(cert.URIs) != 1 || cert.URIs[0].String() != "spiffe://agents-cloud/nodes/node-123" || cert.IsCA {
		t.Fatal("CSR requested identity accepted")
	}
	if !cert.NotAfter.Equal(now.Add(time.Hour)) {
		t.Fatal("incorrect expiry")
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer.certificate)
	if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("server auth accepted")
	}
	if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now.Add(2 * time.Hour), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("expired cert accepted")
	}
}
func TestRejectBadCSRAndCAKeys(t *testing.T) {
	issuer, now := testIssuer(t)
	_, csrPEM, err := GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	broken := append([]byte(nil), csr.Raw...)
	broken[len(broken)-1] ^= 1
	if _, err = ParseCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: broken})); err == nil {
		t.Fatal("forged signature accepted")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ParseCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: raw})); err == nil {
		t.Fatal("RSA accepted")
	}
	_, wrongKey, err := CreateCA(now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = NewIssuer(issuer.CAPEM(), wrongKey); err == nil {
		t.Fatal("wrong CA key accepted")
	}
	for _, id := range []string{"../admin", "x/y", "x?y", ""} {
		if _, _, err = issuer.issueAt(csr, id, "pool", now); err == nil {
			t.Fatal("invalid node id", id)
		}
	}
	if _, _, err = issuer.issueAt(csr, "node", "pool", issuer.certificate.NotAfter.Add(-30*time.Minute)); err == nil {
		t.Fatal("short CA validity accepted")
	}
}

// A new node CA lasts three calendar years from creation by default (OPS-05
// K3, owner decision 2026-12-05; it was one year before, the OPS-36 cliff the
// K0 expiry metric and alerts watch).
func TestCreateCAValidThreeYears(t *testing.T) {
	issuer, now := testIssuer(t)
	if DefaultCAValidityYears != 3 || !issuer.NotAfter().Equal(now.AddDate(3, 0, 0)) || !issuer.NotBefore().Equal(now.Add(-time.Minute)) {
		t.Fatalf("CA validity %s..%s, want %s..%s", issuer.NotBefore(), issuer.NotAfter(), now.Add(-time.Minute), now.AddDate(3, 0, 0))
	}
}

// GenerateCA (the Compose initializer's and probes' CA) has the same default.
func TestGenerateCAUsesDefaultValidity(t *testing.T) {
	before := time.Now()
	cert, key, err := GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewIssuer(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	if issuer.NotAfter().Before(before.AddDate(3, 0, 0).Truncate(time.Second)) || issuer.NotAfter().After(time.Now().AddDate(3, 0, 0)) {
		t.Fatalf("GenerateCA NotAfter %s, want three years from now", issuer.NotAfter())
	}
}

// An explicit validity is one to three whole years; anything else makes no CA.
func TestCreateCAValidForBounds(t *testing.T) {
	now := time.Date(2026, 2, 28, 12, 0, 0, 0, time.UTC)
	for _, years := range []int{1, 2, 3} {
		cert, key, err := CreateCAValidFor(now, years)
		if err != nil {
			t.Fatal(years, err)
		}
		issuer, err := NewIssuer(cert, key)
		if err != nil {
			t.Fatal(years, err)
		}
		if !issuer.NotAfter().Equal(now.AddDate(years, 0, 0)) || !issuer.NotBefore().Equal(now.Add(-time.Minute)) {
			t.Fatalf("%d years: %s..%s", years, issuer.NotBefore(), issuer.NotAfter())
		}
	}
	for _, years := range []int{-1, 0, 4, 10} {
		if cert, key, err := CreateCAValidFor(now, years); err == nil || cert != nil || key != nil {
			t.Fatal(years, "years accepted")
		}
	}
}

// The new default does not touch an existing CA: a one-year CA file loads
// with its own NotAfter, issuance stops at its own cliff, and loading and
// issuing never rewrite the certificate or key file.
func TestExistingOneYearCAKeepsItsValidity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cert, key, err := CreateCAValidFor(now, 1)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	if err = os.WriteFile(certPath, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, p := range []string{certPath, keyPath} {
		if err = os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	issuer, err := Load(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !issuer.NotAfter().Equal(now.AddDate(1, 0, 0)) {
		t.Fatalf("existing CA NotAfter %s, want %s", issuer.NotAfter(), now.AddDate(1, 0, 0))
	}
	_, csrPEM, err := GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = issuer.Issue(csr, "node", "pool"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = issuer.issueAt(csr, "node", "pool", now.AddDate(1, 0, 0).Add(-30*time.Minute)); err == nil {
		t.Fatal("existing one-year CA issued past its own cliff")
	}
	for p, want := range map[string][]byte{certPath: cert, keyPath: key} {
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal(p, "rewritten", err)
		}
		info, err := os.Stat(p)
		if err != nil || !info.ModTime().Equal(old) {
			t.Fatal(p, "modified", err)
		}
	}
}

// CanCover is exactly the rule issueAt enforces: the CA must be valid now and
// still valid strictly after a one-hour certificate issued now expires.
func TestCanCoverBoundaryMatchesIssuer(t *testing.T) {
	issuer, _ := testIssuer(t)
	_, csrPEM, err := GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	last := issuer.NotAfter().Add(-CertificateLifetime)
	for _, c := range []struct {
		name string
		at   time.Time
		want bool
	}{
		{"before not-before", issuer.NotBefore().Add(-time.Nanosecond), false},
		{"at not-before", issuer.NotBefore(), true},
		{"just inside the last hour", last.Add(-time.Nanosecond), true},
		{"exactly one hour before not-after", last, false},
		{"inside the last hour", last.Add(time.Minute), false},
		{"after not-after", issuer.NotAfter().Add(time.Second), false},
	} {
		if got := issuer.CanCover(c.at); got != c.want {
			t.Errorf("%s: CanCover = %v, want %v", c.name, got, c.want)
		}
		_, _, err := issuer.issueAt(csr, "node", "pool", c.at)
		if (err == nil) != c.want {
			t.Errorf("%s: issueAt err = %v, want success %v", c.name, err, c.want)
		}
	}
	if CertificateLifetime != time.Hour {
		t.Fatalf("node certificate lifetime %s, want 1h", CertificateLifetime)
	}
}
