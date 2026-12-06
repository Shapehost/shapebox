//go:build integration

package machines

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/guestpty"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTerminalTicketAtomicConsumeAndAttachmentCAS(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	r, _, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "tickets", terminalTestSpec())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.IssueTerminalTicket(ctx, p, execProject, start.MachineID, r.ID, "control"); !errors.Is(e, ErrConflict) {
		t.Fatal("unbound epoch ticket", e)
	}
	r, e = s.BindTerminalEpoch(ctx, p, execProject, start.MachineID, r.ID, strings.Repeat("a", 32))
	if e != nil {
		t.Fatal(e)
	}
	ticket, e := s.IssueTerminalTicket(ctx, p, execProject, start.MachineID, r.ID, "control")
	if e != nil {
		t.Fatal(e)
	}
	second, e := s.IssueTerminalTicket(ctx, p, execProject, start.MachineID, r.ID, "control")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.IssueTerminalTicket(ctx, p, execProject, start.MachineID, r.ID, "control"); !errors.Is(e, ErrQuotaExceeded) {
		t.Fatal("third ticket", e)
	}
	raw, _ := json.Marshal(ticket)
	if bytes.Contains(raw, []byte(ticket.Token)) {
		t.Fatal("serialized bearer")
	}
	hash, _ := terminalTokenHash(ticket.Token)
	var stored []byte
	if e = db.QueryRowContext(ctx, `SELECT token_hash FROM terminal_tickets WHERE token_hash=$1`, hash).Scan(&stored); e != nil || !bytes.Equal(hash, stored) {
		t.Fatal("hashed storage", e)
	}
	other := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e = s.ConsumeTerminalTicket(ctx, other, ticket.Token); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("different auth session", e)
	}
	results := make(chan TerminalAttachment, 8)
	errs := make(chan error, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, e := s.ConsumeTerminalTicket(ctx, p, ticket.Token)
			if e == nil {
				results <- a
			} else {
				errs <- e
			}
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	var a TerminalAttachment
	count := 0
	for v := range results {
		a = v
		count++
	}
	if count != 1 {
		t.Fatalf("single use winners=%d", count)
	}
	for e := range errs {
		if !errors.Is(e, ErrConflict) {
			t.Fatal(e)
		}
	}
	if _, e = s.ConsumeTerminalTicket(ctx, p, second.Token); !errors.Is(e, ErrConflict) {
		t.Fatal("competing attachment", e)
	}
	// SEC-07: one terminal.attach for the one winner, by the ticket's auth
	// session, and no ticket bytes in the audit log.
	attached := wantAudit(t, ctx, db, "terminal.attach", p.User.ID, execProject, start.MachineID, "")
	if attached.Authn != "ticket" || attached.Session != p.SessionID || detail(attached, "attachment_id") != a.ID || detail(attached, "terminal_session_id") != r.ID || auditMentions(t, ctx, db, ticket.Token) || auditMentions(t, ctx, db, second.Token) {
		t.Fatal("terminal attach event", attached)
	}
	renewed, e := s.RenewTerminalAttachment(ctx, p, execProject, start.MachineID, r.ID, a.ID)
	if e != nil || renewed.ExpiresAt.After(time.Now().Add(61*time.Second)) {
		t.Fatal("renew", renewed, e)
	}
	if e = s.ReleaseTerminalAttachment(ctx, p, execProject, start.MachineID, r.ID, a.ID); e != nil {
		t.Fatal(e)
	}
	b, e := s.ConsumeTerminalTicket(ctx, p, second.Token)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.ReleaseTerminalAttachment(ctx, p, execProject, start.MachineID, r.ID, a.ID); !errors.Is(e, ErrConflict) {
		t.Fatal("old release", e)
	}
	if _, e = s.RenewTerminalAttachment(ctx, p, execProject, start.MachineID, r.ID, b.ID); e != nil {
		t.Fatal("successor damaged", e)
	}
	if _, e = s.ConsumeTerminalTicket(ctx, p, ticket.Token); !errors.Is(e, ErrConflict) {
		t.Fatal("consumed token reused", e)
	}
}

func TestTerminalTicketLiveAuthorityExpiryAndPruning(t *testing.T) {
	for _, cause := range []string{"revoked", "pruned", "demoted", "expired-ticket", "expired-attachment", "stale-incarnation"} {
		t.Run(cause, func(t *testing.T) {
			s, db, ctx, _, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			r, _, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "tickets", terminalTestSpec())
			if e != nil {
				t.Fatal(e)
			}
			r, e = s.BindTerminalEpoch(ctx, p, execProject, start.MachineID, r.ID, strings.Repeat("b", 32))
			if e != nil {
				t.Fatal(e)
			}
			ticket, e := s.IssueTerminalTicket(ctx, p, execProject, start.MachineID, r.ID, "control")
			if e != nil {
				t.Fatal(e)
			}
			var a TerminalAttachment
			if cause == "expired-attachment" {
				a, e = s.ConsumeTerminalTicket(ctx, p, ticket.Token)
				if e != nil {
					t.Fatal(e)
				}
			}
			switch cause {
			case "revoked":
				_, e = db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, p.SessionID)
			case "pruned":
				_, e = db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE id=$1`, p.SessionID)
			case "demoted":
				_, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id=$2`, execProject, p.User.ID)
			case "expired-ticket":
				_, e = db.ExecContext(ctx, `UPDATE terminal_tickets SET issued_at=issued_at-interval '2 minutes',expires_at=expires_at-interval '2 minutes' WHERE terminal_id=$1`, r.ID)
			case "expired-attachment":
				_, e = db.ExecContext(ctx, `UPDATE terminal_sessions SET attachment_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, r.ID)
			case "stale-incarnation":
				_, e = db.ExecContext(ctx, `UPDATE terminal_sessions SET machine_generation=machine_generation+1 WHERE id=$1`, r.ID)
			}
			if e != nil {
				t.Fatal(e)
			}
			if cause == "expired-attachment" {
				if _, e = s.RenewTerminalAttachment(ctx, p, execProject, start.MachineID, r.ID, a.ID); e == nil {
					t.Fatal("expired attachment renewed")
				}
				return
			}
			if _, e = s.ConsumeTerminalTicket(ctx, p, ticket.Token); e == nil {
				t.Fatal("invalid authority consumed")
			}
			if cause == "expired-ticket" {
				n, e := s.PurgeTerminalTickets(ctx, p, execProject)
				if e != nil || n != 1 {
					t.Fatal("purge", n, e)
				}
				var count int
				if e = db.QueryRowContext(ctx, `SELECT count(*) FROM terminal_sessions WHERE id=$1`, r.ID).Scan(&count); e != nil || count != 1 {
					t.Fatal("identity removed", count, e)
				}
				if _, e = s.ConsumeTerminalTicket(ctx, p, ticket.Token); e == nil {
					t.Fatal("purged token accepted")
				}
			}
		})
	}
}

func TestTerminalTicketBoundedPurgeAndProjectCapacity(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	r, _, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "ticket-capacity", terminalTestSpec())
	if e != nil {
		t.Fatal(e)
	}
	r, e = s.BindTerminalEpoch(ctx, p, execProject, start.MachineID, r.ID, strings.Repeat("c", 32))
	if e != nil {
		t.Fatal(e)
	}
	// Consumed capabilities still occupy retained storage until absolute expiry.
	_, e = db.ExecContext(ctx, `INSERT INTO terminal_tickets(token_hash,terminal_id,user_id,auth_session_id,project_id,machine_id,machine_generation,mode,issued_at,expires_at,consumed_at,attachment_id) SELECT decode(lpad(to_hex(g),64,'0'),'hex'),$1,$2,$3,$4,$5,$6,'control',transaction_timestamp(),transaction_timestamp()+interval '60 seconds',transaction_timestamp(),repeat('a',32) FROM generate_series(1,4096) g`, r.ID, p.User.ID, p.SessionID, execProject, start.MachineID, r.MachineGeneration)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.IssueTerminalTicket(ctx, p, execProject, start.MachineID, r.ID, "control"); !errors.Is(e, ErrQuotaExceeded) {
		t.Fatal("unbounded retained tickets", e)
	}
	_, e = db.ExecContext(ctx, `UPDATE terminal_tickets SET issued_at=issued_at-interval '2 minutes',expires_at=expires_at-interval '2 minutes' WHERE terminal_id=$1`, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	n, e := s.PurgeTerminalTickets(ctx, p, execProject)
	if e != nil || n != 256 {
		t.Fatal("bounded purge", n, e)
	}
	var count int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM terminal_tickets WHERE terminal_id=$1`, r.ID).Scan(&count); e != nil || count != 4096-256 {
		t.Fatal("purge count", count, e)
	}
	if _, e = s.IssueTerminalTicket(ctx, p, execProject, start.MachineID, r.ID, "control"); e != nil {
		t.Fatal("expired capacity not recovered", e)
	}
}

func TestTerminalAuthorizeEveryActionWithoutRenewal(t *testing.T) {
	for _, cause := range []string{"actions", "expired", "released", "old", "revoked", "stale"} {
		t.Run(cause, func(t *testing.T) {
			s, db, ctx, _, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			r, _, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "authorize", terminalTestSpec())
			if e != nil {
				t.Fatal(e)
			}
			r, e = s.BindTerminalEpoch(ctx, p, execProject, start.MachineID, r.ID, strings.Repeat("d", 32))
			if e != nil {
				t.Fatal(e)
			}
			ticket, e := s.IssueTerminalTicket(ctx, p, execProject, start.MachineID, r.ID, "control")
			if e != nil {
				t.Fatal(e)
			}
			a, e := s.ConsumeTerminalTicket(ctx, p, ticket.Token)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.AuthorizeTerminal(ctx, p, execProject, start.MachineID, r.ID, a.ID, "open"); e != nil {
				t.Fatal("opening authorize", e)
			}
			for _, action := range []string{"read", "input", "resize", "inspect"} {
				if _, e = s.AuthorizeTerminal(ctx, p, execProject, start.MachineID, r.ID, a.ID, action); !errors.Is(e, ErrConflict) {
					t.Fatal("unproved open allowed", action, e)
				}
			}
			if _, e = s.AuthorizeTerminal(ctx, p, execProject, start.MachineID, r.ID, a.ID, "arbitrary"); !errors.Is(e, ErrInvalid) {
				t.Fatal("unknown action", e)
			}
			if _, e = s.AuthorizeTerminal(ctx, p, execProject, start.MachineID, r.ID, strings.Repeat("f", 32), "open"); !errors.Is(e, ErrConflict) {
				t.Fatal("wrong attachment", e)
			}
			q, e := r.OpenRequest()
			if e != nil {
				t.Fatal(e)
			}
			h, e := q.SHA256()
			if e != nil {
				t.Fatal(e)
			}
			proof := guestpty.Result{Version: guestpty.Version, SessionID: r.ID, AgentEpoch: r.AgentEpoch, RequestSHA256: h, Status: "running", WriterLease: strings.Repeat("e", 32), NextSequence: 1, Rows: 24, Cols: 80}
			r, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, r.ID, "opening", "open", r.Revision, &proof)
			if e != nil {
				t.Fatal(e)
			}
			switch cause {
			case "actions":
				for _, action := range []string{"open", "read", "input", "resize", "inspect", "close"} {
					v, e := s.AuthorizeTerminal(ctx, p, execProject, start.MachineID, r.ID, a.ID, action)
					if e != nil || v.AttachmentExpiresAt == nil || !v.AttachmentExpiresAt.Equal(a.ExpiresAt) {
						t.Fatal("authorize changed expiry or denied", action, e)
					}
				}
				var expires time.Time
				if e = db.QueryRowContext(ctx, `SELECT attachment_expires_at FROM terminal_sessions WHERE id=$1`, r.ID).Scan(&expires); e != nil || !expires.Equal(a.ExpiresAt) {
					t.Fatal("authorization renewed stored expiry", e)
				}
				return
			case "expired":
				_, e = db.ExecContext(ctx, `UPDATE terminal_sessions SET attachment_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, r.ID)
			case "released", "old":
				e = s.ReleaseTerminalAttachment(ctx, p, execProject, start.MachineID, r.ID, a.ID)
				if e == nil && cause == "old" {
					var next TerminalTicket
					next, e = s.IssueTerminalTicket(ctx, p, execProject, start.MachineID, r.ID, "control")
					if e == nil {
						_, e = s.ConsumeTerminalTicket(ctx, p, next.Token)
					}
				}
			case "revoked":
				_, e = db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, p.SessionID)
			case "stale":
				_, e = db.ExecContext(ctx, `UPDATE terminal_sessions SET machine_generation=machine_generation+1 WHERE id=$1`, r.ID)
			}
			if e != nil {
				t.Fatal(e)
			}
			for _, action := range []string{"open", "read", "input", "resize", "inspect", "close"} {
				if _, e = s.AuthorizeTerminal(ctx, p, execProject, start.MachineID, r.ID, a.ID, action); e == nil {
					t.Fatal("invalid authority accepted", cause, action)
				}
			}
		})
	}
}
