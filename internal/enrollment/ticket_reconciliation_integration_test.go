//go:build integration

package enrollment

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

func issuedExpectation(ticket Ticket, key string) TicketExpectation {
	return TicketExpectation{TicketID: ticket.ID, ReservedNodeID: ticket.ReservedNodeID, Pool: ticket.Pool, RequestKey: key, TTL: time.Minute, ExpiresAt: ticket.ExpiresAt}
}

func TestReconcileTicketBindsIssuance(t *testing.T) {
	s, db, ctx := fixture(t)
	ticket, err := s.Issue(ctx, "admin", "pool", "handoff", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	want := issuedExpectation(ticket, "handoff")
	check := func(actor string, in TicketExpectation, mode TicketDisposition, wantErr error) {
		t.Helper()
		got, err := s.ReconcileTicket(ctx, actor, in, mode)
		if got != (TicketReceipt{}) || !errors.Is(err, wantErr) {
			t.Fatal("unexpected reconciliation result", err)
		}
	}
	check("viewer", want, InspectTicket, ErrUnauthorized)
	if _, err = db.ExecContext(ctx, "UPDATE auth_users SET platform_admin=true WHERE id='viewer'"); err != nil {
		t.Fatal(err)
	}
	check("viewer", want, WithdrawUnusedTicket, ErrUnavailable)
	check("admin", want, "", ErrInvalid)
	for _, change := range []func(*TicketExpectation){
		func(w *TicketExpectation) { w.TicketID = "00000000000000000000000000000000" },
		func(w *TicketExpectation) { w.ReservedNodeID = "00000000000000000000000000000000" },
		func(w *TicketExpectation) { w.Pool = "other" },
		func(w *TicketExpectation) { w.RequestKey = "other" },
		func(w *TicketExpectation) { w.ExpiresAt = w.ExpiresAt.Add(time.Nanosecond) },
		func(w *TicketExpectation) { w.TTL += time.Second },
	} {
		other := want
		change(&other)
		check("admin", other, WithdrawUnusedTicket, ErrUnavailable)
	}
	pending, err := s.ReconcileTicket(ctx, "admin", want, InspectTicket)
	if err != nil || pending.Status != "pending" || pending.ReservedNodeID != ticket.ReservedNodeID || pending.TicketID != ticket.ID || !pending.ExpiresAt.Equal(ticket.ExpiresAt) {
		t.Fatal("missing pending receipt", err)
	}
	withdrawn, err := s.ReconcileTicket(ctx, "admin", want, WithdrawUnusedTicket)
	if err != nil || withdrawn.Status != "cancelled" || withdrawn.CancelledAt.IsZero() || withdrawn.CancellationReason != CancelWithdrawn {
		t.Fatal("unused ticket survived", err)
	}
	for _, mode := range []TicketDisposition{InspectTicket, WithdrawUnusedTicket} {
		again, err := s.ReconcileTicket(ctx, "admin", want, mode)
		if err != nil || again != withdrawn {
			t.Fatal("withdrawal replay changed", err)
		}
	}
	if _, err = s.Redeem(ctx, ticket.Token, csr(t)); !errors.Is(err, ErrUnavailable) {
		t.Fatal("withdrawal failed to fence redemption")
	}
	if events := enrollmentAudit(t, ctx, db, "enrollment.ticket.cancel", ticket.ID); len(events) != 1 || events[0].Reason != CancelWithdrawn {
		t.Fatal("missing or duplicate withdrawal audit")
	}
	if _, err = db.ExecContext(ctx, "DELETE FROM enrollment_ticket_cancellations WHERE ticket_id=$1", ticket.ID); err != nil {
		t.Fatal(err)
	}
	check("admin", want, WithdrawUnusedTicket, ErrUnavailable)
	if _, err = db.ExecContext(ctx, "UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='admin'"); err != nil {
		t.Fatal(err)
	}
	check("admin", want, InspectTicket, ErrUnauthorized)
}

func TestReconcileTicketAfterLostRedemption(t *testing.T) {
	s, db, ctx, ticket, request, identity := enrolled(t)
	want := issuedExpectation(ticket, "rotation")
	original := leaf(t, identity)
	fp := sha256.Sum256(original.Raw)
	check := func(store *Store, verified, revoked bool) {
		t.Helper()
		got, err := store.ReconcileTicket(ctx, "admin", want, WithdrawUnusedTicket)
		if err != nil || got.Status != "consumed" || got.CSRMatched != verified || got.NodeRevoked != revoked ||
			got.CertificateSHA256 != hex.EncodeToString(fp[:]) || got.ConsumedAt.IsZero() || !got.CancelledAt.IsZero() {
			t.Fatal("missing historical redemption", err)
		}
	}
	check(s, false, false)
	want.CSRPEM = append([]byte("unexpected prefix\n"), request...)
	if got, err := s.ReconcileTicket(ctx, "admin", want, InspectTicket); !errors.Is(err, ErrInvalid) || got != (TicketReceipt{}) {
		t.Fatal("accepted ambiguous CSR input")
	}
	want.CSRPEM = csr(t)
	if got, err := s.ReconcileTicket(ctx, "admin", want, WithdrawUnusedTicket); !errors.Is(err, ErrConflict) || got != (TicketReceipt{}) {
		t.Fatal("wrong CSR confirmed")
	}
	want.CSRPEM = request
	check(s, true, false)
	untrusted := NewStore(db, nil)
	if got, err := untrusted.ReconcileTicket(ctx, "admin", want, InspectTicket); !errors.Is(err, ErrUnavailable) || got != (TicketReceipt{}) {
		t.Fatal("trusted a database CA without an independent pin")
	}
	untrusted.SetNodeCATrust(NodeCATrust{VerifyOnly: []nodepki.CAIdentity{{CertSHA256: [32]byte(s.active)}}})
	check(untrusted, true, false)
	rotated, err := s.Rotate(ctx, original, "rotate", csr(t))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.AcknowledgeRotation(ctx, leaf(t, rotated), "rotate"); err != nil {
		t.Fatal(err)
	}
	check(s, true, false)
	if err = s.Revoke(ctx, "admin", ticket.ReservedNodeID); err != nil {
		t.Fatal(err)
	}
	check(s, true, true)
	if len(enrollmentAudit(t, ctx, db, "enrollment.ticket.cancel", ticket.ID)) != 0 {
		t.Fatal("consumed ticket cancelled")
	}
	if _, err = db.ExecContext(ctx, "UPDATE enrollment_tickets SET certificate_der='x'::bytea WHERE id=$1", ticket.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReconcileTicket(ctx, "admin", want, InspectTicket); !errors.Is(err, ErrUnavailable) || got != (TicketReceipt{}) {
		t.Fatal("accepted conflicting certificate evidence")
	}
}

func TestReconcileTicketExpiredAndAuditRollback(t *testing.T) {
	s, db, ctx := fixture(t)
	ticket, err := s.Issue(ctx, "admin", "pool", "expired", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	want := issuedExpectation(ticket, "expired")
	if err = db.QueryRowContext(ctx, "UPDATE enrollment_tickets SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1 RETURNING expires_at", ticket.ID).Scan(&want.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReconcileTicket(ctx, "admin", want, InspectTicket); err != nil || got.Status != "expired" {
		t.Fatal("expiry ignored", err)
	}
	if _, err = db.ExecContext(ctx, "ALTER TABLE audit_events ADD CONSTRAINT refuse_cancel CHECK (action<>'enrollment.ticket.cancel')"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReconcileTicket(ctx, "admin", want, WithdrawUnusedTicket); err == nil || got != (TicketReceipt{}) {
		t.Fatal("returned receipt for failed commit")
	}
	if got, err := s.ReconcileTicket(ctx, "admin", want, InspectTicket); err != nil || got.Status != "expired" {
		t.Fatal("audit failure left partial cancellation", err)
	}
	if _, err = db.ExecContext(ctx, "ALTER TABLE audit_events DROP CONSTRAINT refuse_cancel"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReconcileTicket(ctx, "admin", want, WithdrawUnusedTicket); err != nil || got.Status != "cancelled" {
		t.Fatal("failed to withdraw expired grant", err)
	}
}

func TestReconcileTicketConcurrentRedemption(t *testing.T) {
	s, _, ctx := fixture(t)
	for i := range 6 {
		key := fmt.Sprintf("handoff-%d", i)
		ticket, err := s.Issue(ctx, "admin", "pool", key, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		want := issuedExpectation(ticket, key)
		want.CSRPEM = csr(t)
		redeemed := make(chan error, 1)
		go func() { _, err := s.Redeem(ctx, ticket.Token, want.CSRPEM); redeemed <- err }()
		got, err := s.ReconcileTicket(ctx, "admin", want, WithdrawUnusedTicket)
		redemption := <-redeemed
		if err != nil {
			t.Fatal(err)
		}
		switch got.Status {
		case "consumed":
			if redemption != nil || !got.CSRMatched {
				t.Fatal("missing concurrent redemption", redemption)
			}
		case "cancelled":
			if !errors.Is(redemption, ErrUnavailable) {
				t.Fatal("concurrent withdrawal did not win", redemption)
			}
		default:
			t.Fatal("nonterminal withdrawal result")
		}
		replay, err := s.ReconcileTicket(ctx, "admin", want, InspectTicket)
		if err != nil || got != replay {
			t.Fatal("terminal receipt changed", err)
		}
	}
}

func TestReconcileTicketConflictingIssuerEvidence(t *testing.T) {
	s, db, ctx, ticket, request, identity := enrolled(t)
	want := issuedExpectation(ticket, "rotation")
	want.CSRPEM = request
	// Legacy reservations and inconsistent terminal records cannot be
	// treated as a fresh pending attempt by changing the disposition.
	other, err := s.Issue(ctx, "admin", "pool", "collision", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE enrollment_tickets SET reserved_node_id=NULL WHERE id=$1", ticket.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReconcileTicket(ctx, "admin", want, WithdrawUnusedTicket); !errors.Is(err, ErrUnavailable) || got != (TicketReceipt{}) {
		t.Fatal("accepted missing reservation")
	}
	if _, err = db.ExecContext(ctx, "UPDATE enrollment_tickets SET reserved_node_id=$2 WHERE id=$1", other.ID, identity.NodeID); err != nil {
		t.Fatal(err)
	}
	collision := issuedExpectation(other, "collision")
	collision.ReservedNodeID = identity.NodeID
	if got, err := s.ReconcileTicket(ctx, "admin", collision, WithdrawUnusedTicket); !errors.Is(err, ErrConflict) || got != (TicketReceipt{}) {
		t.Fatal("accepted unrelated node as redemption evidence")
	}
	if len(enrollmentAudit(t, ctx, db, "enrollment.ticket.cancel", other.ID)) != 0 {
		t.Fatal("collision mutated another grant")
	}
}
