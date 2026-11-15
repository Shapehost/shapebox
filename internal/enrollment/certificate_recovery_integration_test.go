//go:build integration

package enrollment

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"testing"
	"time"
)

func TestCertificateRecoveryExpiredSameNode(t *testing.T) {
	s, db, ctx, _, _, original := enrolled(t)
	prior := sha256.Sum256(leaf(t, original).Raw)
	req := csr(t)
	b, _ := pem.Decode(req)
	h := sha256.Sum256(b.Bytes)
	issue := func(key string) (RecoveryTicket, error) {
		return s.IssueCertificateRecovery(ctx, "admin", original.NodeID, key, hex.EncodeToString(prior[:]), hex.EncodeToString(h[:]), time.Minute)
	}
	if _, e := issue("live"); !errors.Is(e, ErrConflict) {
		t.Fatal("live identity recovery", e)
	}
	// Database expiry is a unit fixture, not a certificate/TLS acceptance claim.
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET cert_not_after=clock_timestamp()-interval '1 second',last_sequence=17 WHERE id=$1`, original.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_certificates SET not_before=clock_timestamp()-interval '2 hours',not_after=clock_timestamp()-interval '1 second' WHERE node_id=$1`, original.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_certificates SET status='retired' WHERE node_id=$1`, original.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e := issue("retired"); !errors.Is(e, ErrConflict) {
		t.Fatal("retired current certificate recovery", e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_certificates SET status='active' WHERE node_id=$1`, original.NodeID); e != nil {
		t.Fatal(e)
	}
	ticket, e := issue("recover")
	if e != nil {
		t.Fatal(e)
	}
	replay, e := issue("recover")
	if e != nil || replay.Token != "" || replay.ID != ticket.ID {
		t.Fatal("ticket replay", e)
	}
	if _, e = s.RedeemCertificateRecovery(ctx, ticket.Token, csr(t)); !errors.Is(e, ErrConflict) {
		t.Fatal("changed CSR", e)
	}
	result, e := s.RedeemCertificateRecovery(ctx, ticket.Token, req)
	if e != nil {
		t.Fatal(e)
	}
	again, e := s.RedeemCertificateRecovery(ctx, ticket.Token, req)
	if e != nil || !bytes.Equal(result.CertificatePEM, again.CertificatePEM) {
		t.Fatal("lost response replay", e)
	}
	if result.NodeID != original.NodeID || result.Pool != original.Pool {
		t.Fatal("identity changed")
	}
	var sequence, epoch int64
	var qualified bool
	if e = db.QueryRowContext(ctx, `SELECT last_sequence,qualification_epoch,qualification_id IS NOT NULL FROM nodes WHERE id=$1`, original.NodeID).Scan(&sequence, &epoch, &qualified); e != nil {
		t.Fatal(e)
	}
	if sequence != 17 || epoch != 1 || qualified {
		t.Fatal("identity state altered", sequence, epoch, qualified)
	}
	if e = s.Revoke(ctx, "admin", original.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RedeemCertificateRecovery(ctx, ticket.Token, req); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked replay", e)
	}
}

func TestCertificateRecoveryConcurrentAndAdminRevocation(t *testing.T) {
	s, db, ctx, _, _, original := enrolled(t)
	rotated, err := s.Rotate(ctx, leaf(t, original), "pending-before-expiry", csr(t))
	if err != nil {
		t.Fatal(err)
	}
	original = rotated

	prior := sha256.Sum256(leaf(t, original).Raw)
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET cert_not_after=clock_timestamp()-interval '1 second' WHERE id=$1`, original.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_certificates SET not_before=clock_timestamp()-interval '2 hours',not_after=clock_timestamp()-interval '1 second' WHERE node_id=$1`, original.NodeID); e != nil {
		t.Fatal(e)
	}
	request := csr(t)
	b, _ := pem.Decode(request)
	h := sha256.Sum256(b.Bytes)
	if _, e := s.IssueCertificateRecovery(ctx, "viewer", original.NodeID, "bad", hex.EncodeToString(prior[:]), hex.EncodeToString(h[:]), time.Minute); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer", e)
	}
	ticket, e := s.IssueCertificateRecovery(ctx, "admin", original.NodeID, "one", hex.EncodeToString(prior[:]), hex.EncodeToString(h[:]), time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=false WHERE id='admin'`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RedeemCertificateRecovery(ctx, ticket.Token, request); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("admin revoked", e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_users SET platform_admin=true WHERE id='admin'`); e != nil {
		t.Fatal(e)
	}
	type answer struct {
		identity Identity
		err      error
	}
	answers := make(chan answer, 2)
	for i := 0; i < 2; i++ {
		go func() { v, e := s.RedeemCertificateRecovery(ctx, ticket.Token, request); answers <- answer{v, e} }()
	}
	a, z := <-answers, <-answers
	if a.err != nil || z.err != nil || !bytes.Equal(a.identity.CertificatePEM, z.identity.CertificatePEM) {
		t.Fatal("concurrent exact replay", a.err, z.err)
	}
	var acknowledged, superseded bool
	if e = db.QueryRowContext(ctx, `SELECT acknowledged_at IS NOT NULL,superseded_at IS NOT NULL FROM node_rotation_receipts WHERE node_id=$1 AND rotation_key='pending-before-expiry'`, original.NodeID).Scan(&acknowledged, &superseded); e != nil {
		t.Fatal(e)
	}
	if acknowledged || !superseded {
		t.Fatal("recovery fabricated rotation ACK", acknowledged, superseded)
	}
	if _, e = s.Rotate(ctx, leaf(t, a.identity), "after-recovery", csr(t)); e != nil {
		t.Fatal("normal rotation after recovery", e)
	}
	if _, e = s.RedeemCertificateRecovery(ctx, ticket.Token, request); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("superseded recovery replay", e)
	}
}

type recoveryDelayedIssuer struct{ Issuer }

func (i recoveryDelayedIssuer) Issue(c *x509.CertificateRequest, n, p string) ([]byte, []byte, error) {
	time.Sleep(1100 * time.Millisecond)
	return i.Issuer.Issue(c, n, p)
}
func TestCertificateRecoveryExpiryDuringSigningRollsBack(t *testing.T) {
	s, db, ctx, _, _, original := enrolled(t)
	prior := sha256.Sum256(leaf(t, original).Raw)
	req := csr(t)
	b, _ := pem.Decode(req)
	h := sha256.Sum256(b.Bytes)
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET cert_not_after=clock_timestamp()-interval '1 second' WHERE id=$1`, original.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_certificates SET not_before=clock_timestamp()-interval '2 hours',not_after=clock_timestamp()-interval '1 second' WHERE node_id=$1`, original.NodeID); e != nil {
		t.Fatal(e)
	}
	ticket, e := s.IssueCertificateRecovery(ctx, "admin", original.NodeID, "expiry", hex.EncodeToString(prior[:]), hex.EncodeToString(h[:]), time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_certificate_recoveries SET expires_at=clock_timestamp()+interval '1 second' WHERE id=$1`, ticket.ID); e != nil {
		t.Fatal(e)
	}
	s.issuer = recoveryDelayedIssuer{s.issuer}
	if _, e = s.RedeemCertificateRecovery(ctx, ticket.Token, req); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("expired during signer", e)
	}
	var fp []byte
	var epoch, count int64
	var consumed bool
	if e = db.QueryRowContext(ctx, `SELECT cert_fingerprint,qualification_epoch FROM nodes WHERE id=$1`, original.NodeID).Scan(&fp, &epoch); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM node_certificates WHERE node_id=$1`, original.NodeID).Scan(&count); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT consumed_at IS NOT NULL FROM node_certificate_recoveries WHERE id=$1`, ticket.ID).Scan(&consumed); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(fp, prior[:]) || epoch != 0 || count != 1 || consumed {
		t.Fatal("expired recovery mutated identity")
	}
}
