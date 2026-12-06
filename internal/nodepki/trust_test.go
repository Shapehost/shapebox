package nodepki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func trustIssuer(t *testing.T, now time.Time) (*Issuer, []byte) {
	t.Helper()
	ca, key, err := CreateCA(now)
	if err != nil {
		t.Fatal(err)
	}
	i, err := NewIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return i, ca
}

func issuedLeaf(t *testing.T, i *Issuer) *x509.Certificate {
	t.Helper()
	_, csrPEM, err := GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := i.Issue(csr, "node-a", "pool")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(certPEM)
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func verifies(leaf *x509.Certificate, pool *x509.CertPool) bool {
	_, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err == nil
}

// selfSigned makes a certificate with key from template, self-signed.
func selfSigned(t *testing.T, template *x509.Certificate, public ed25519.PublicKey, private ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// The active CA alone signs; the pool verifies under both members and
// nothing else (design §2.1 rule 1).
func TestTrustSetVerifiesBothSignsWithActiveOnly(t *testing.T) {
	now := time.Now()
	c1, c1PEM := trustIssuer(t, now)
	c2, _ := trustIssuer(t, now)
	c3, _ := trustIssuer(t, now)
	// C2 active, C1 verify-only: phase R2-R3.
	trust, err := NewTrustSet(c2, [][]byte{c1PEM})
	if err != nil {
		t.Fatal(err)
	}
	if trust.Issuer() != c2 {
		t.Fatal("the active CA is not the issuer")
	}
	if v := trust.VerifyOnly(); len(v) != 1 || !v[0].Equal(c1.Certificate()) {
		t.Fatal("verify-only member")
	}
	pool := trust.Pool()
	if !verifies(issuedLeaf(t, c1), pool) || !verifies(issuedLeaf(t, c2), pool) {
		t.Fatal("a member's leaf does not verify under the trust set")
	}
	if verifies(issuedLeaf(t, c3), pool) {
		t.Fatal("a leaf of a CA outside the set verifies")
	}
	// What the trust set's issuer signs chains to C2 only.
	leaf := issuedLeaf(t, trust.Issuer())
	only := func(i *Issuer) *x509.CertPool { p := x509.NewCertPool(); p.AddCert(i.Certificate()); return p }
	if !verifies(leaf, only(c2)) || verifies(leaf, only(c1)) {
		t.Fatal("the trust set signed with a verify-only CA")
	}
	// Without a verify-only CA the set is the active CA alone, as before K2.
	single, err := NewTrustSet(c2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if verifies(issuedLeaf(t, c1), single.Pool()) || !verifies(issuedLeaf(t, c2), single.Pool()) || len(single.VerifyOnly()) != 0 {
		t.Fatal("a single-CA trust set")
	}
}

func TestNewTrustSetRefusals(t *testing.T) {
	now := time.Now()
	active, activePEM := trustIssuer(t, now)
	_, otherPEM := trustIssuer(t, now)
	_, thirdPEM := trustIssuer(t, now)

	// The active CA's key re-signed into a new certificate is not a new CA.
	resigned := *active.Certificate()
	resigned.SerialNumber = big.NewInt(99)
	resignedPEM := selfSigned(t, &resigned, active.Certificate().PublicKey.(ed25519.PublicKey), active.key.(ed25519.PrivateKey))

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "x"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	notCA := base
	notCA.IsCA = false
	noSign := base
	noSign.KeyUsage = x509.KeyUsageDigitalSignature
	// Signed by another key: not self-signed.
	_, foreign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	derForeign, err := x509.CreateCertificate(rand.Reader, &base, &base, public, foreign)
	if err != nil {
		t.Fatal(err)
	}
	// A self-signed CA with a key type nodes cannot use (P-384).
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	derP384, err := x509.CreateCertificate(rand.Reader, &base, &base, &p384.PublicKey, p384)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][][]byte{
		"unsupported key":  {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derP384})},
		"active itself":    {activePEM},
		"active key":       {resignedPEM},
		"two":              {otherPEM, thirdPEM},
		"duplicate":        {otherPEM, otherPEM},
		"not a CA":         {selfSigned(t, &notCA, public, private)},
		"no cert signing":  {selfSigned(t, &noSign, public, private)},
		"not self-signed":  {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derForeign})},
		"trailing block":   {append(append([]byte(nil), otherPEM...), thirdPEM...)},
		"key not cert":     {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})},
		"empty":            {nil},
		"garbage":          {[]byte("not a pem")},
		"oversized":        {make([]byte, MaxPEMBytes+1)},
		"header in block":  {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"a": "b"}, Bytes: active.Certificate().Raw})},
		"leaf certificate": {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuedLeaf(t, active).Raw})},
	}
	for name, pems := range cases {
		if _, err := NewTrustSet(active, pems); err == nil {
			t.Fatal("accepted:", name)
		}
	}
	if _, err := NewTrustSet(nil, nil); err == nil {
		t.Fatal("accepted a trust set without an active CA")
	}
	// A well-formed CA of its own key is accepted, even once expired: it
	// then verifies nothing.
	expired := base
	expired.NotBefore, expired.NotAfter = now.Add(-48*time.Hour), now.Add(-24*time.Hour)
	expiredPEM := selfSigned(t, &expired, public, private)
	trust, err := NewTrustSet(active, [][]byte{expiredPEM})
	if err != nil {
		t.Fatal("expired verify-only CA", err)
	}
	if len(trust.VerifyOnly()) != 1 {
		t.Fatal("expired verify-only CA not kept")
	}
}

func TestIssuerCertificateNilSafe(t *testing.T) {
	var i *Issuer
	if i.Certificate() != nil {
		t.Fatal("nil issuer has a certificate")
	}
	active, _ := trustIssuer(t, time.Now())
	if c := active.Certificate(); c == nil || !c.IsCA {
		t.Fatal("issuer certificate")
	}
}

// OPS-05 K2b: the CA identity is the certificate DER hash and the SPKI hash
// of the re-encoded key; a re-signed certificate keeps the SPKI identity.
func TestCAIdentityOfReSignedCA(t *testing.T) {
	caPEM, keyPEM, err := CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ParseCA(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	id, err := IdentityOf(cert)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if id.CertSHA256 != sha256.Sum256(cert.Raw) || id.SPKISHA256 != sha256.Sum256(spki) {
		t.Fatal("identity is not the DER and SPKI hashes")
	}
	kb, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signer := key.(crypto.Signer)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(99), Subject: cert.Subject, NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: cert.KeyUsage}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := x509.ParseCertificate(der)
	resigned, err := IdentityOf(other)
	if err != nil || resigned.SPKISHA256 != id.SPKISHA256 || resigned.CertSHA256 == id.CertSHA256 {
		t.Fatalf("re-signed identity %x %x vs %x %x: %v", resigned.CertSHA256, resigned.SPKISHA256, id.CertSHA256, id.SPKISHA256, err)
	}
	if _, err = IdentityOf(nil); err == nil {
		t.Fatal("nil certificate has an identity")
	}
	issuer, err := NewIssuer(caPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	verifyPEM, _, err := CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	trust, err := NewTrustSet(issuer, [][]byte{verifyPEM})
	if err != nil {
		t.Fatal(err)
	}
	active, verify, err := trust.Identities()
	verifyCert, _ := ParseCA(verifyPEM)
	want, _ := IdentityOf(verifyCert)
	if err != nil || active != id || len(verify) != 1 || verify[0] != want {
		t.Fatalf("trust identities %v %v %v", active, verify, err)
	}
}
