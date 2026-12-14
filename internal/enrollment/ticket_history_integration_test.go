//go:build integration

package enrollment

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/nodepki"
)

func TestReconcileTicketHistoricalCertificate(t *testing.T) {
	s, db, ctx, ticket, request, identity := enrolled(t)
	want := issuedExpectation(ticket, "rotation")
	want.CSRPEM = request
	reader := NewStore(db, nil)
	reader.SetNodeCATrust(NodeCATrust{Active: nodepki.CAIdentity{CertSHA256: [32]byte(s.active)}})
	if got, err := reader.ReconcileTicket(ctx, "admin", want, InspectTicket); err != nil || !got.CSRMatched {
		t.Error("read-only active CA pin refused", err)
	}

	replacement := csr(t)
	rotated, err := s.Rotate(ctx, leaf(t, identity), "other", replacement)
	if err != nil {
		t.Fatal(err)
	}
	req, err := nodepki.ParseCSR(replacement)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(req.Raw)
	if _, err = db.ExecContext(ctx, "UPDATE enrollment_tickets SET certificate_der=$2,certificate_pem=$3,csr_sha256=$4,consumed_at=clock_timestamp() WHERE id=$1", ticket.ID, leaf(t, rotated).Raw, rotated.CertificatePEM, hash[:]); err != nil {
		t.Fatal(err)
	}
	want.CSRPEM = replacement
	if got, err := s.ReconcileTicket(ctx, "admin", want, InspectTicket); !errors.Is(err, ErrUnavailable) || got != (TicketReceipt{}) {
		t.Error("confirmed rotated identity as original", err)
	}
}

func TestReconcileTicketAuditMismatch(t *testing.T) {
	s, db, ctx := fixture(t)
	for _, tc := range []string{"missing issuance", "duplicate issuance", "changed issuer", "changed cancellation", "lost cancellation", "early cancellation"} {
		t.Run(tc, func(t *testing.T) {
			ticket, err := s.Issue(ctx, "admin", "pool", tc, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			want := issuedExpectation(ticket, tc)
			actor := "admin"
			switch tc {
			case "missing issuance":
				if _, err = db.ExecContext(ctx, "INSERT INTO enrollment_tickets(id,pool,issuer_user_id,idempotency_key,requested_ttl_seconds,token_hash,expires_at,reserved_node_id) VALUES(repeat('1',32),'pool','admin','legacy',60,decode(repeat('22',32),'hex'),$1,repeat('3',32))", ticket.ExpiresAt); err != nil {
					t.Fatal(err)
				}
				legacy, err := s.Issue(ctx, "admin", "pool", "legacy", time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				want = issuedExpectation(legacy, "legacy")
			case "duplicate issuance":
				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if err = audit.RecordAndCommit(ctx, tx, audit.Admin("admin", "enrollment.ticket.issue", audit.OutcomeSucceeded).Target("", ticket.ID).With("reserved_node_id", ticket.ReservedNodeID, "ttl_seconds", 60)); err != nil {
					t.Fatal(err)
				}
			case "changed issuer":
				actor = "viewer"
				if _, err = db.ExecContext(ctx, "UPDATE auth_users SET platform_admin=true WHERE id='viewer'"); err != nil {
					t.Fatal(err)
				}
				if _, err = db.ExecContext(ctx, "UPDATE enrollment_tickets SET issuer_user_id='viewer' WHERE id=$1", ticket.ID); err != nil {
					t.Fatal(err)
				}
			default:
				if _, err = s.CancelTicket(ctx, "admin", ticket.ID, CancelCompromised); err != nil {
					t.Fatal(err)
				}
				switch tc {
				case "changed cancellation":
					_, err = db.ExecContext(ctx, "UPDATE enrollment_ticket_cancellations SET reason='withdrawn' WHERE ticket_id=$1", ticket.ID)
				case "lost cancellation":
					_, err = db.ExecContext(ctx, "WITH lost AS (DELETE FROM enrollment_ticket_cancellations WHERE ticket_id=$1) UPDATE enrollment_tickets SET cancelled_at=NULL WHERE id=$1", ticket.ID)
				case "early cancellation":
					_, err = db.ExecContext(ctx, "WITH changed AS (UPDATE enrollment_tickets SET cancelled_at=expires_at-interval '2 minutes' WHERE id=$1 RETURNING cancelled_at) UPDATE enrollment_ticket_cancellations SET created_at=(SELECT cancelled_at FROM changed) WHERE ticket_id=$1", ticket.ID)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			prior := len(enrollmentAudit(t, ctx, db, "enrollment.ticket.cancel", want.TicketID))
			if got, err := s.ReconcileTicket(ctx, actor, want, WithdrawUnusedTicket); !errors.Is(err, ErrUnavailable) || got != (TicketReceipt{}) {
				t.Error("accepted conflicting history", err)
			}
			if n := len(enrollmentAudit(t, ctx, db, "enrollment.ticket.cancel", want.TicketID)); n != prior {
				t.Error("conflict appended cancellation")
			}
			if tc == "missing issuance" {
				if _, err = s.CancelTicket(ctx, "admin", want.TicketID, CancelCompromised); err != nil {
					t.Error("ordinary cancellation blocked", err)
				}
			}
		})
	}
}

func TestReconcileTicketRetainsOtherAdministratorCancellation(t *testing.T) {
	s, db, ctx := fixture(t)
	ticket, err := s.Issue(ctx, "admin", "pool", "handoff", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE auth_users SET platform_admin=true WHERE id='viewer'"); err != nil {
		t.Fatal(err)
	}
	cancelled, err := s.CancelTicket(ctx, "viewer", ticket.ID, CancelCompromised)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := s.Issue(ctx, "admin", "pool", "handoff", time.Minute)
	if err != nil || replayed.Token != "" || replayed.ID != ticket.ID {
		t.Fatal("issuance replay changed", err)
	}
	want := issuedExpectation(replayed, "handoff")
	got, err := s.ReconcileTicket(ctx, "admin", want, WithdrawUnusedTicket)
	if err != nil || got.Status != "cancelled" || got.CancellationReason != CancelCompromised || !got.CancelledAt.Equal(cancelled.CancelledAt) {
		t.Fatal("lost other administrator's cancellation", err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE enrollment_ticket_cancellations SET actor_user_id='admin' WHERE ticket_id=$1", ticket.ID); err != nil {
		t.Fatal(err)
	}
	if got, err = s.ReconcileTicket(ctx, "admin", want, InspectTicket); !errors.Is(err, ErrUnavailable) || got != (TicketReceipt{}) {
		t.Fatal("ignored cancellation actor drift", err)
	}
}

func TestReconcileTicketMissingCSREvidence(t *testing.T) {
	s, db, ctx, ticket, _, _ := enrolled(t)
	if _, err := db.ExecContext(ctx, "UPDATE enrollment_tickets SET csr_sha256=decode(repeat('00',32),'hex') WHERE id=$1", ticket.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReconcileTicket(ctx, "admin", issuedExpectation(ticket, "rotation"), InspectTicket); !errors.Is(err, ErrUnavailable) || got != (TicketReceipt{}) {
		t.Fatal("accepted changed CSR digest without independent CSR", err)
	}
}
