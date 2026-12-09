//go:build integration

package enrollment

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// OPS-05 K2 (docs/design/authority-key-rotation.md §2.3): every certificate
// the store records names the CA that signed it, and only the active CA can
// sign one.

func newCA(t *testing.T) (*nodepki.Issuer, []byte) {
	t.Helper()
	ca, key, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.NewIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, ca
}

func caSHA256(t *testing.T, caPEM []byte) []byte {
	t.Helper()
	b, _ := pem.Decode(caPEM)
	if b == nil {
		t.Fatal("CA PEM")
	}
	sum := sha256.Sum256(b.Bytes)
	return sum[:]
}

func issuerOf(t *testing.T, db *sql.DB, ctx context.Context, id Identity) []byte {
	t.Helper()
	fp := sha256.Sum256(leaf(t, id).Raw)
	var issuer []byte
	if err := db.QueryRowContext(ctx, `SELECT issuer_sha256 FROM node_certificates WHERE fingerprint=$1`, fp[:]).Scan(&issuer); err != nil {
		t.Fatal(err)
	}
	return issuer
}

// revs3Accepts is the REV_S3 (3cadf7d1) node's check of an issued identity
// (internal/nodeclient/rotation.go:105-126 at 3cadf7d1): the first block of
// ca_pem must equal the first block of the pinned file, and the leaf must
// verify under a pool of every certificate in the pinned file.
func revs3Accepts(pinned []byte, id Identity) bool {
	expected, _ := pem.Decode(pinned)
	returned, _ := pem.Decode(id.CAPEM)
	if expected == nil || returned == nil || !bytes.Equal(expected.Bytes, returned.Bytes) {
		return false
	}
	block, rest := pem.Decode(id.CertificatePEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pinned) {
		return false
	}
	_, err = cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err == nil
}

func TestIssuerRecordedAtEveryIssue(t *testing.T) {
	s, db, ctx := fixture(t)
	c1, c1PEM := newCA(t)
	s = NewStore(db, c1)
	want := caSHA256(t, c1PEM)
	if !bytes.Equal(s.active, want) {
		t.Fatal("store did not take the issuer's CA as active")
	}
	ticket, err := s.Issue(ctx, "admin", "pool", "issuer-enroll", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := s.Redeem(ctx, ticket.Token, csr(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := issuerOf(t, db, ctx, enrolled); !bytes.Equal(got, want) {
		t.Fatalf("enrollment issuer %x, want %x", got, want)
	}
	if !bytes.Equal(enrolled.CAPEM, c1PEM) || !revs3Accepts(c1PEM, enrolled) {
		t.Fatal("enrollment ca_pem is not exactly the active CA a REV_S3 node pins")
	}
	rotated, err := s.Rotate(ctx, leaf(t, enrolled), "issuer-rotate", csr(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := issuerOf(t, db, ctx, rotated); !bytes.Equal(got, want) {
		t.Fatalf("rotation issuer %x, want %x", got, want)
	}
	if !bytes.Equal(rotated.CAPEM, c1PEM) || !revs3Accepts(c1PEM, rotated) {
		t.Fatal("rotation ca_pem is not exactly the active CA a REV_S3 node pins")
	}
	if err = s.AcknowledgeRotation(ctx, leaf(t, rotated), "issuer-rotate"); err != nil {
		t.Fatal(err)
	}
	r := issueExpiredRecovery(t, s, db, ctx, "issuer")
	recovered, err := s.RedeemCertificateRecovery(ctx, r.ticket.Token, r.csr)
	if err != nil {
		t.Fatal(err)
	}
	if got := issuerOf(t, db, ctx, recovered); !bytes.Equal(got, want) {
		t.Fatalf("recovery issuer %x, want %x", got, want)
	}
	if !bytes.Equal(recovered.CAPEM, c1PEM) || !revs3Accepts(c1PEM, recovered) {
		t.Fatal("recovery ca_pem is not exactly the active CA a REV_S3 node pins")
	}

	// A control plane restarted with C2 active (C1 verify-only) issues
	// under C2, records C2, and leaves the C1 rows as they were. A REV_S3
	// node pinned to C1 refuses the C2 leaf (design §7.3): it fails closed.
	c2, c2PEM := newCA(t)
	s2 := NewStore(db, c2)
	next, err := s2.Rotate(ctx, leaf(t, rotated), "issuer-rotate-c2", csr(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := issuerOf(t, db, ctx, next); !bytes.Equal(got, caSHA256(t, c2PEM)) {
		t.Fatalf("rotation under C2 recorded %x", got)
	}
	if !bytes.Equal(next.CAPEM, c2PEM) {
		t.Fatal("rotation under C2 returned another ca_pem")
	}
	if revs3Accepts(c1PEM, next) {
		t.Fatal("a REV_S3 node pinned to C1 would accept a C2 leaf")
	}
	if got := issuerOf(t, db, ctx, rotated); !bytes.Equal(got, want) {
		t.Fatal("the C1 row's issuer changed")
	}
}

// crossIssuer claims one active CA but signs with another, as a control plane
// would if a verify-only CA could reach the signer.
type crossIssuer struct {
	claimed *nodepki.Issuer
	signer  *nodepki.Issuer
}

func (c crossIssuer) Certificate() *x509.Certificate { return c.claimed.Certificate() }
func (c crossIssuer) Issue(r *x509.CertificateRequest, n, p string) ([]byte, []byte, error) {
	return c.signer.Issue(r, n, p)
}

func TestVerifyOnlyCACannotAuthorizeIssuance(t *testing.T) {
	_, db, ctx := fixture(t)
	c1, _ := newCA(t)
	c2, _ := newCA(t)
	honest := NewStore(db, c1)
	ticket, err := honest.Issue(ctx, "admin", "pool", "cross-enrolled", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := honest.Redeem(ctx, ticket.Token, csr(t))
	if err != nil {
		t.Fatal(err)
	}
	// Active C2, C1 verify-only: a leaf signed by C1 is refused on every path.
	s := NewStore(db, crossIssuer{claimed: c2, signer: c1})
	count := func() (n int) {
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM node_certificates`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	before := count()
	fresh, err := s.Issue(ctx, "admin", "pool", "cross-enroll", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Redeem(ctx, fresh.Token, csr(t)); !errors.Is(err, ErrInvalid) {
		t.Fatal("enrollment under a non-active CA", err)
	}
	if _, err = s.Rotate(ctx, leaf(t, enrolled), "cross-rotate", csr(t)); !errors.Is(err, ErrInvalid) {
		t.Fatal("rotation under a non-active CA", err)
	}
	r := issueExpiredRecovery(t, honest, db, ctx, "cross")
	after := count()
	if _, err = s.RedeemCertificateRecovery(ctx, r.ticket.Token, r.csr); !errors.Is(err, ErrInvalid) {
		t.Fatal("recovery under a non-active CA", err)
	}
	if after != before+1 || count() != after {
		t.Fatal("a refused issuance recorded a certificate")
	}
	// The same pair the right way round is accepted.
	if _, err = NewStore(db, crossIssuer{claimed: c1, signer: c1}).RedeemCertificateRecovery(ctx, r.ticket.Token, r.csr); err != nil {
		t.Fatal("recovery under the active CA", err)
	}
}

func TestLegacyCertificateKeepsNullIssuer(t *testing.T) {
	s, db, ctx, _, _, original := enrolled(t)
	fp := sha256.Sum256(leaf(t, original).Raw)
	// A row written before 0076 has no issuer. It still authenticates: the
	// chain is the transport's check and the row is the database's.
	if _, err := db.ExecContext(ctx, `ALTER TABLE node_certificates DISABLE TRIGGER node_certificate_issuer_immutable`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE node_certificates SET issuer_sha256=NULL WHERE fingerprint=$1`, fp[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE node_certificates ENABLE TRIGGER node_certificate_issuer_immutable`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Heartbeat(ctx, leaf(t, original), 1, []byte(`{}`)); err != nil {
		t.Fatal("legacy row no longer authenticates", err)
	}
	rotated, err := s.Rotate(ctx, leaf(t, original), "legacy-rotate", csr(t))
	if err != nil {
		t.Fatal(err)
	}
	if issuerOf(t, db, ctx, rotated) == nil {
		t.Fatal("rotation from a legacy row recorded no issuer")
	}
	var legacy []byte
	if err = db.QueryRowContext(ctx, `SELECT issuer_sha256 FROM node_certificates WHERE fingerprint=$1`, fp[:]).Scan(&legacy); err != nil || legacy != nil {
		t.Fatal("legacy row was backfilled", hex.EncodeToString(legacy), err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE node_certificates SET issuer_sha256=$2 WHERE fingerprint=$1`, fp[:], s.active); err == nil {
		t.Fatal("backfill accepted")
	}
}

// A second trusted CA changes only the chain check (design §2.1 rule 2). A
// leaf that chains to the verify-only CA, with an enrolled node's serial and
// SPIFFE URI but not its exact DER, is not that node: the database check by
// fingerprint refuses it, while the node's genuine certificate under the same
// CA keeps authenticating.
func TestVerifyOnlyCALeafNeedsEnrolledFingerprint(t *testing.T) {
	_, db, ctx := fixture(t)
	c1PEM, c1KeyPEM, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c1, err := nodepki.NewIssuer(c1PEM, c1KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	honest := NewStore(db, c1)
	ticket, err := honest.Issue(ctx, "admin", "pool", "forged-serial", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	enrolledID, err := honest.Redeem(ctx, ticket.Token, csr(t))
	if err != nil {
		t.Fatal(err)
	}
	genuine := leaf(t, enrolledID)
	// C2 active, C1 verify-only.
	c2, _ := newCA(t)
	s := NewStore(db, c2)
	keyBlock, _ := pem.Decode(c1KeyPEM)
	caKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: genuine.SerialNumber, NotBefore: genuine.NotBefore, NotAfter: genuine.NotAfter, URIs: genuine.URIs, BasicConstraintsValid: true, KeyUsage: genuine.KeyUsage, ExtKeyUsage: genuine.ExtKeyUsage}
	der, err := x509.CreateCertificate(rand.Reader, template, c1.Certificate(), public, caKey)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if forged.CheckSignatureFrom(c1.Certificate()) != nil || forged.SerialNumber.Cmp(genuine.SerialNumber) != 0 || bytes.Equal(forged.Raw, genuine.Raw) {
		t.Fatal("forged leaf setup")
	}
	if _, err = s.Heartbeat(ctx, forged, 1, []byte(`{}`)); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("forged verify-only-CA leaf heartbeat", err)
	}
	if _, err = s.Rotate(ctx, forged, "forged-rotate", csr(t)); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("forged verify-only-CA leaf rotation", err)
	}
	var n int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM node_rotation_receipts WHERE rotation_key='forged-rotate'`).Scan(&n); err != nil || n != 0 {
		t.Fatal("forged rotation recorded a receipt", n, err)
	}
	if _, err = s.Heartbeat(ctx, genuine, 1, []byte(`{}`)); err != nil {
		t.Fatal("the node's genuine verify-only-CA certificate no longer authenticates", err)
	}
}
