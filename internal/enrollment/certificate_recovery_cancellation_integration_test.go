//go:build integration

package enrollment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// expiredRecovery enrolls one node under its own enrollment key, expires its
// certificate (a database fixture, not a TLS claim) and issues one recovery
// ticket for it under recoveryKey.
type expiredRecovery struct {
	node   string
	prior  []byte
	csr    []byte
	ticket RecoveryTicket
}

func issueExpiredRecovery(t *testing.T, s *Store, db *sql.DB, ctx context.Context, name string) expiredRecovery {
	t.Helper()
	enroll, err := s.Issue(ctx, "admin", "pool", "enroll-"+name, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := s.Redeem(ctx, enroll.Token, csr(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE nodes SET cert_not_after=clock_timestamp()-interval '1 second' WHERE id=$1`,
		`UPDATE node_certificates SET not_before=clock_timestamp()-interval '2 hours',not_after=clock_timestamp()-interval '1 second' WHERE node_id=$1`,
	} {
		if _, err = db.ExecContext(ctx, q, identity.NodeID); err != nil {
			t.Fatal(err)
		}
	}
	prior := sha256.Sum256(leaf(t, identity).Raw)
	request := csr(t)
	b, _ := pem.Decode(request)
	h := sha256.Sum256(b.Bytes)
	ticket, err := s.IssueCertificateRecovery(ctx, "admin", identity.NodeID, "recover-"+name, hex.EncodeToString(prior[:]), hex.EncodeToString(h[:]), 5*time.Minute)
	if err != nil || ticket.Token == "" {
		t.Fatal("recovery ticket", err)
	}
	return expiredRecovery{identity.NodeID, prior[:], request, ticket}
}

type countingIssuer struct {
	Issuer
	calls atomic.Int32
}

func (i *countingIssuer) Issue(c *x509.CertificateRequest, n, p string) ([]byte, []byte, error) {
	i.calls.Add(1)
	return i.Issuer.Issue(c, n, p)
}

func recoveryCancellationCount(t *testing.T, db *sql.DB, ctx context.Context) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM node_certificate_recovery_cancellations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestCancelCertificateRecoveryOwnershipBeforeState is the SEC-56/57/58 rule
// for INS-08: after the administrator check, an unknown node, an unknown
// ticket, a malformed identifier and another node's ticket (live, cancelled or
// consumed) all answer ErrUnauthorized, before any state of the ticket is
// read, and write nothing.
func TestCancelCertificateRecoveryOwnershipBeforeState(t *testing.T) {
	s, db, ctx := fixture(t)
	a := issueExpiredRecovery(t, s, db, ctx, "a")
	b := issueExpiredRecovery(t, s, db, ctx, "b")
	c := issueExpiredRecovery(t, s, db, ctx, "c")
	// b is cancelled and c is consumed: a foreign path must not reveal either
	// state (no replay, no ErrConflict, no ErrRecoveryRedeemed).
	if _, err := s.CancelCertificateRecovery(ctx, "admin", b.node, b.ticket.ID, CancelWithdrawn); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemCertificateRecovery(ctx, c.ticket.Token, c.csr); err != nil {
		t.Fatal(err)
	}
	ghost := "0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name, actor, node, id, reason string
		want                          error
	}{
		{"invalid reason", "admin", a.node, a.ticket.ID, "because", ErrInvalid},
		{"empty reason", "admin", a.node, a.ticket.ID, "", ErrInvalid},
		{"non-admin", "viewer", a.node, a.ticket.ID, CancelWithdrawn, ErrUnauthorized},
		{"unknown user", "nobody", a.node, a.ticket.ID, CancelWithdrawn, ErrUnauthorized},
		{"unknown ticket", "admin", a.node, ghost, CancelWithdrawn, ErrUnauthorized},
		{"malformed ticket", "admin", a.node, "not-a-ticket", CancelWithdrawn, ErrUnauthorized},
		{"unknown node", "admin", ghost, a.ticket.ID, CancelWithdrawn, ErrUnauthorized},
		{"empty node", "admin", "", a.ticket.ID, CancelWithdrawn, ErrUnauthorized},
		{"foreign live ticket", "admin", a.node, b.ticket.ID, CancelWithdrawn, ErrUnauthorized},
		{"foreign cancelled ticket same reason", "admin", a.node, b.ticket.ID, CancelWithdrawn, ErrUnauthorized},
		{"foreign cancelled ticket other reason", "admin", a.node, b.ticket.ID, CancelCompromised, ErrUnauthorized},
		{"foreign consumed ticket", "admin", a.node, c.ticket.ID, CancelWithdrawn, ErrUnauthorized},
		{"own ticket under unknown node", "admin", ghost, c.ticket.ID, CancelWithdrawn, ErrUnauthorized},
		{"non-admin foreign", "viewer", a.node, b.ticket.ID, CancelWithdrawn, ErrUnauthorized},
	} {
		if _, err := s.CancelCertificateRecovery(ctx, tc.actor, tc.node, tc.id, tc.reason); !errors.Is(err, tc.want) {
			t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
	if n := recoveryCancellationCount(t, db, ctx); n != 1 {
		t.Fatal("refused cancellation wrote an audit record", n)
	}
	var cancelled bool
	if err := db.QueryRowContext(ctx, `SELECT cancelled_at IS NOT NULL FROM node_certificate_recoveries WHERE id=$1`, a.ticket.ID).Scan(&cancelled); err != nil || cancelled {
		t.Fatal("refused cancellation cancelled the ticket", cancelled, err)
	}
	// a's ticket is untouched and still redeems.
	if _, err := s.RedeemCertificateRecovery(ctx, a.ticket.Token, a.csr); err != nil {
		t.Fatal("refused cancellation broke the live ticket", err)
	}
}

func TestCancelCertificateRecoveryRefusesRedemptionAndIsIdempotent(t *testing.T) {
	s, db, ctx := fixture(t)
	r := issueExpiredRecovery(t, s, db, ctx, "one")
	first, err := s.CancelCertificateRecovery(ctx, "admin", r.node, r.ticket.ID, CancelIssuanceReplyLost)
	if err != nil {
		t.Fatal(err)
	}
	if first.Replayed || first.RecoveryID != r.ticket.ID || first.NodeID != r.node || first.Reason != CancelIssuanceReplyLost || first.TicketState != RecoveryTicketPending || first.CancelledBy != "admin" || first.CancelledAt.IsZero() {
		t.Fatalf("unexpected cancellation %+v", first)
	}
	replay, err := s.CancelCertificateRecovery(ctx, "admin", r.node, r.ticket.ID, CancelIssuanceReplyLost)
	if err != nil || !replay.Replayed || !replay.CancelledAt.Equal(first.CancelledAt) || replay.TicketState != RecoveryTicketPending || replay.CancelledBy != "admin" || replay.Reason != CancelIssuanceReplyLost {
		t.Fatalf("idempotent replay %+v %v", replay, err)
	}
	if _, err = s.CancelCertificateRecovery(ctx, "admin", r.node, r.ticket.ID, CancelCompromised); !errors.Is(err, ErrConflict) {
		t.Fatal("different reason replaced the audit record", err)
	}
	// Another administrator replays the same record unchanged.
	if _, err = db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin2','admin2@example.test','unused',true)`); err != nil {
		t.Fatal(err)
	}
	other, err := s.CancelCertificateRecovery(ctx, "admin2", r.node, r.ticket.ID, CancelIssuanceReplyLost)
	if err != nil || !other.Replayed || other.CancelledBy != "admin" {
		t.Fatalf("replay by another administrator %+v %v", other, err)
	}

	// The cancelled ticket never redeems, never reaches the CA signer, and
	// the identity is unchanged.
	signer := &countingIssuer{Issuer: s.issuer}
	s.issuer = signer
	if _, err = s.RedeemCertificateRecovery(ctx, r.ticket.Token, r.csr); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("cancelled ticket redeemed", err)
	}
	if signer.calls.Load() != 0 {
		t.Fatal("cancelled ticket reached the signer", signer.calls.Load())
	}
	s.issuer = signer.Issuer
	var fp []byte
	var certs int
	var consumed bool
	if err = db.QueryRowContext(ctx, `SELECT n.cert_fingerprint,(SELECT count(*) FROM node_certificates WHERE node_id=n.id),(SELECT consumed_at IS NOT NULL FROM node_certificate_recoveries WHERE id=$2) FROM nodes n WHERE n.id=$1`, r.node, r.ticket.ID).Scan(&fp, &certs, &consumed); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fp, r.prior) || certs != 1 || consumed {
		t.Fatal("cancelled ticket changed the identity", certs, consumed)
	}
	var reason, state, actor string
	var audits int
	if err = db.QueryRowContext(ctx, `SELECT reason,ticket_state,actor_user_id,count(*) OVER () FROM node_certificate_recovery_cancellations WHERE recovery_id=$1`, r.ticket.ID).Scan(&reason, &state, &actor, &audits); err != nil || reason != CancelIssuanceReplyLost || state != RecoveryTicketPending || actor != "admin" || audits != 1 {
		t.Fatal("audit record", reason, state, actor, audits, err)
	}
	// Issuance replay still reports the ticket identity without a token.
	b, _ := pem.Decode(r.csr)
	h := sha256.Sum256(b.Bytes)
	again, err := s.IssueCertificateRecovery(ctx, "admin", r.node, "recover-one", hex.EncodeToString(r.prior), hex.EncodeToString(h[:]), 5*time.Minute)
	if err != nil || again.ID != r.ticket.ID || again.Token != "" {
		t.Fatal("issuance replay after cancellation", err)
	}
	// A fresh ticket for the same expired identity still recovers it.
	fresh, err := s.IssueCertificateRecovery(ctx, "admin", r.node, "recover-fresh", hex.EncodeToString(r.prior), hex.EncodeToString(h[:]), 5*time.Minute)
	if err != nil || fresh.Token == "" {
		t.Fatal("fresh ticket after cancellation", err)
	}
	if _, err = s.RedeemCertificateRecovery(ctx, fresh.Token, r.csr); err != nil {
		t.Fatal("fresh ticket after cancellation", err)
	}
	// The consumed fresh ticket is typed, and the database also refuses.
	if _, err = s.CancelCertificateRecovery(ctx, "admin", r.node, fresh.ID, CancelWithdrawn); !errors.Is(err, ErrRecoveryRedeemed) {
		t.Fatal("redeemed ticket cancelled", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE node_certificate_recoveries SET cancelled_at=clock_timestamp() WHERE id=$1`, fresh.ID); !constraintError(err, "node_certificate_recovery_cancel_unconsumed") {
		t.Fatal("database admitted cancellation of a consumed ticket", err)
	}
	// Cancellation is final and never consumable in the database.
	if _, err = db.ExecContext(ctx, `UPDATE node_certificate_recoveries SET cancelled_at=NULL WHERE id=$1`, r.ticket.ID); !constraintError(err, "node_certificate_recovery_cancel_final") {
		t.Fatal("database cleared a cancellation", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE node_certificate_recoveries SET cancelled_at=clock_timestamp()+interval '1 hour' WHERE id=$1`, r.ticket.ID); !constraintError(err, "node_certificate_recovery_cancel_final") {
		t.Fatal("database moved a cancellation", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE node_certificate_recoveries SET consumed_at=clock_timestamp(),certificate_pem='c',ca_pem='a',new_fingerprint=decode(repeat('ab',32),'hex') WHERE id=$1`, r.ticket.ID); !constraintError(err, "node_certificate_recovery_cancel_unconsumed") {
		t.Fatal("database consumed a cancelled ticket", err)
	}
	for _, q := range []string{
		`INSERT INTO node_certificate_recovery_cancellations(recovery_id,actor_user_id,reason,ticket_state) VALUES($1,'admin','because','pending')`,
		`INSERT INTO node_certificate_recovery_cancellations(recovery_id,actor_user_id,reason,ticket_state) VALUES($1,'admin','withdrawn','consumed')`,
	} {
		if _, err = db.ExecContext(ctx, q, fresh.ID); err == nil {
			t.Fatal("untyped audit record admitted", q)
		}
	}

	// A disabled administrator cannot replay.
	if _, err = db.ExecContext(ctx, "UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='admin'"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CancelCertificateRecovery(ctx, "admin", r.node, r.ticket.ID, CancelIssuanceReplyLost); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("disabled administrator replayed cancellation", err)
	}
}

func TestCancelCertificateRecoveryExpiredAndRevoked(t *testing.T) {
	s, db, ctx := fixture(t)
	expired := issueExpiredRecovery(t, s, db, ctx, "expired")
	if _, err := db.ExecContext(ctx, `UPDATE node_certificate_recoveries SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, expired.ticket.ID); err != nil {
		t.Fatal(err)
	}
	got, err := s.CancelCertificateRecovery(ctx, "admin", expired.node, expired.ticket.ID, CancelWithdrawn)
	if err != nil || got.TicketState != RecoveryTicketExpired || got.Replayed {
		t.Fatalf("expired ticket cancellation %+v %v", got, err)
	}
	again, err := s.CancelCertificateRecovery(ctx, "admin", expired.node, expired.ticket.ID, CancelWithdrawn)
	if err != nil || again.TicketState != RecoveryTicketExpired || !again.Replayed {
		t.Fatalf("expired ticket replay %+v %v", again, err)
	}
	// A revoked node's outstanding ticket can still be cancelled for the record.
	revoked := issueExpiredRecovery(t, s, db, ctx, "revoked")
	if err = s.Revoke(ctx, "admin", revoked.node); err != nil {
		t.Fatal(err)
	}
	got, err = s.CancelCertificateRecovery(ctx, "admin", revoked.node, revoked.ticket.ID, CancelCompromised)
	if err != nil || got.TicketState != RecoveryTicketPending {
		t.Fatalf("revoked node ticket cancellation %+v %v", got, err)
	}
	if n := recoveryCancellationCount(t, db, ctx); n != 2 {
		t.Fatal("audit records", n)
	}
}

func TestCancelCertificateRecoveryRacesRedemptionExactlyOnce(t *testing.T) {
	s, db, ctx := fixture(t)
	for i := 0; i < 8; i++ {
		r := issueExpiredRecovery(t, s, db, ctx, fmt.Sprintf("race-%d", i))
		var wg sync.WaitGroup
		var cancelErr, redeemErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, cancelErr = s.CancelCertificateRecovery(ctx, "admin", r.node, r.ticket.ID, CancelWithdrawn)
		}()
		go func() { defer wg.Done(); _, redeemErr = s.RedeemCertificateRecovery(ctx, r.ticket.Token, r.csr) }()
		wg.Wait()
		var consumed, cancelled bool
		var audits int
		if err := db.QueryRowContext(ctx, `SELECT consumed_at IS NOT NULL,cancelled_at IS NOT NULL,(SELECT count(*) FROM node_certificate_recovery_cancellations WHERE recovery_id=$1) FROM node_certificate_recoveries WHERE id=$1`, r.ticket.ID).Scan(&consumed, &cancelled, &audits); err != nil {
			t.Fatal(err)
		}
		switch {
		case cancelErr == nil && errors.Is(redeemErr, ErrUnauthorized) && cancelled && !consumed && audits == 1:
		case redeemErr == nil && errors.Is(cancelErr, ErrRecoveryRedeemed) && consumed && !cancelled && audits == 0:
		default:
			t.Fatalf("race %d: cancel=%v redeem=%v consumed=%v cancelled=%v audits=%d", i, cancelErr, redeemErr, consumed, cancelled, audits)
		}
	}
}
