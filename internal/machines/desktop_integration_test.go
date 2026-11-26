//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestdesktop"
	"strings"
	"sync"
	"testing"
)

func desktopResult(d guestdesktop.Discovery) guestdesktop.DiscoveryResult {
	h, _ := d.SHA256()
	return guestdesktop.DiscoveryResult{Version: 1, Discovery: d, RequestSHA256: h, Epochs: guestdesktop.Epochs{GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32), DesktopEpoch: strings.Repeat("b", 32)}}
}
func TestDesktopDiscoveryPrincipalModeAndEpochBinding(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "viewer")
	r, replay, e := s.CreateDesktop(ctx, p, execProject, start.MachineID, "desktop", "view")
	if e != nil || replay {
		t.Fatal(e)
	}
	same, replay, e := s.CreateDesktop(ctx, p, execProject, start.MachineID, "desktop", "view")
	if e != nil || !replay || same.Discovery != r.Discovery {
		t.Fatal("challenge replay", e)
	}
	if _, _, e = s.CreateDesktop(ctx, p, execProject, start.MachineID, "control", "control"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer control", e)
	}
	if _, e = s.IssueDesktopTicket(ctx, p, execProject, start.MachineID, r.ID); !errors.Is(e, ErrConflict) {
		t.Fatal("ticket before discovery", e)
	}
	result := desktopResult(r.Discovery)
	if _, e = s.CompleteDesktopDiscovery(ctx, cert, result); !errors.Is(e, ErrConflict) {
		t.Fatal("unissued discovery accepted", e)
	}
	d, g, e := s.DesktopDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if e = executiongrant.VerifyDesktopDiscovery(s.signer.PublicKey(), g, d, g.Payload.IssuedAt); e != nil {
		t.Fatal(e)
	}
	r, e = s.CompleteDesktopDiscovery(ctx, cert, result)
	if e != nil || r.Result == nil {
		t.Fatal(e)
	}
	if _, e = s.CompleteDesktopDiscovery(ctx, cert, result); e != nil {
		t.Fatal("exact report replay", e)
	}
	wrongBoot := result
	wrongBoot.GuestBootID = "11111111-1111-1111-1111-111111111111"
	if _, e = s.CompleteDesktopDiscovery(ctx, cert, wrongBoot); !errors.Is(e, ErrConflict) {
		t.Fatal("wrong guest boot accepted", e)
	}
	changed := result
	changed.DesktopEpoch = strings.Repeat("c", 32)
	if _, e = s.CompleteDesktopDiscovery(ctx, cert, changed); !errors.Is(e, ErrConflict) {
		t.Fatal("epoch changed under challenge", e)
	}
	foreign := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e = s.GetDesktop(ctx, foreign, execProject, start.MachineID, r.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("principal adoption", e)
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), "auth_session_id") {
		t.Fatal("private auth session leaked")
	}
}
func TestDesktopTicketsConcurrentConsumptionGrantAndRevocation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	r, _, e := s.CreateDesktop(ctx, p, execProject, start.MachineID, "desktop", "control")
	if e != nil {
		t.Fatal(e)
	}
	d, _, e := s.DesktopDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CompleteDesktopDiscovery(ctx, cert, desktopResult(d)); e != nil {
		t.Fatal(e)
	}
	ticket, e := s.IssueDesktopTicket(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(ticket)
	if strings.Contains(string(raw), ticket.Token) {
		t.Fatal("plaintext ticket serialized")
	}
	if _, e = s.ConsumeDesktopTicketFor(ctx, p, execProject, start.MachineID, strings.Repeat("f", 32), ticket.Token); e == nil {
		t.Fatal("wrong URL consumed ticket")
	}
	var wg sync.WaitGroup
	results := make(chan DesktopAttachment, 2)
	failures := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, e := s.ConsumeDesktopTicketFor(ctx, p, execProject, start.MachineID, r.ID, ticket.Token)
			if e != nil {
				failures <- e
			} else {
				results <- a
			}
		}()
	}
	wg.Wait()
	if len(results) != 1 || len(failures) != 1 {
		t.Fatal("one-use race", len(results), len(failures))
	}
	if e := <-failures; !errors.Is(e, ErrConflict) {
		t.Fatal("unexpected losing consumption error", e)
	}
	a := <-results
	q := guestdesktop.Request{Version: 1, Action: "open", Identity: a.Identity, ExpiresAt: a.ExpiresAt}
	g, e := s.AuthorizeDesktopRequest(ctx, p, execProject, start.MachineID, r.ID, q)
	if e != nil {
		t.Fatal(e)
	}
	if e = executiongrant.VerifyDesktopOpen(s.signer.PublicKey(), g, guestdesktop.Open{Version: 1, Identity: q.Identity, ExpiresAt: q.ExpiresAt}, g.Payload.IssuedAt); e != nil {
		t.Fatal(e)
	}
	q.Identity.Mode = guestdesktop.ModeView
	if _, e = s.AuthorizeDesktopRequest(ctx, p, execProject, start.MachineID, r.ID, q); !errors.Is(e, ErrConflict) {
		t.Fatal("changed signed mode", e)
	}
	renewed, e := s.RenewDesktopAttachment(ctx, p, execProject, start.MachineID, r.ID, a.Identity.AttachmentID)
	if e != nil || renewed.Identity != a.Identity {
		t.Fatal(e)
	}
	if _, e = s.RevokeDesktop(ctx, p, execProject, start.MachineID, r.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CheckDesktopAttachment(ctx, p, execProject, start.MachineID, r.ID, a.Identity.AttachmentID); e == nil {
		t.Fatal("revoked stream retained authority")
	}
	if _, e = s.IssueDesktopTicket(ctx, p, execProject, start.MachineID, r.ID); e == nil {
		t.Fatal("revoked ticket issued")
	}
	if e = s.ReleaseDesktopAttachment(ctx, p, execProject, start.MachineID, r.ID, a.Identity.AttachmentID); e != nil {
		t.Fatal("cleanup replay", e)
	}
}
func TestDesktopDiscoveryExpiryAndLiveAuthorityDrift(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	r, _, e := s.CreateDesktop(ctx, p, execProject, start.MachineID, "expires", "control")
	if e != nil {
		t.Fatal(e)
	}
	d, _, e := s.DesktopDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE desktop_sessions SET created_at=created_at-interval '2 minutes',expires_at=expires_at-interval '2 minutes',discovery_expires_at=discovery_expires_at-interval '2 minutes' WHERE id=$1`, r.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CompleteDesktopDiscovery(ctx, cert, desktopResult(d)); !errors.Is(e, ErrConflict) {
		t.Fatal("stale report", e)
	}
	r, _, e = s.CreateDesktop(ctx, p, execProject, start.MachineID, "fresh", "control")
	if e != nil {
		t.Fatal(e)
	}
	d, _, e = s.DesktopDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CompleteDesktopDiscovery(ctx, cert, desktopResult(d)); e != nil {
		t.Fatal(e)
	}
	ticket, e := s.IssueDesktopTicket(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	a, e := s.ConsumeDesktopTicketFor(ctx, p, execProject, start.MachineID, r.ID, ticket.Token)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE node_capacities SET resource_policy_sha256=repeat('0',64)`); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RenewDesktopAttachment(ctx, p, execProject, start.MachineID, r.ID, a.Identity.AttachmentID); !errors.Is(e, ErrNoCapacity) {
		t.Fatal("resource drift renewed", e)
	}
	if _, e = s.RevokeDesktop(ctx, p, execProject, start.MachineID, r.ID); e != nil {
		t.Fatal("cannot revoke after drift", e)
	}
}
func TestDesktopTokenDomainAndMalformed(t *testing.T) {
	token := strings.Repeat("A", 43)
	d, e := desktopTokenHash(token)
	if e != nil {
		t.Fatal(e)
	}
	terminal, e := terminalTokenHash(token)
	if e != nil || string(d) == string(terminal) {
		t.Fatal("token cross-domain")
	}
	for _, v := range []string{"", token + "=", strings.Repeat("x", 2048)} {
		if _, e = desktopTokenHash(v); e == nil {
			t.Fatal("bad token")
		}
	}
}

func TestDesktopLiveRevocationAndOneMachineStream(t *testing.T) {
	for _, cause := range []string{"membership", "auth", "disabled", "certificate", "generation"} {
		t.Run(cause, func(t *testing.T) {
			s, db, ctx, cert, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			r, _, e := s.CreateDesktop(ctx, p, execProject, start.MachineID, "one", "control")
			if e != nil {
				t.Fatal(e)
			}
			d, _, e := s.DesktopDiscovery(ctx, p, execProject, start.MachineID, r.ID)
			if e != nil {
				t.Fatal(e)
			}
			result := desktopResult(d)
			if _, e = s.CompleteDesktopDiscovery(ctx, cert, result); e != nil {
				t.Fatal(e)
			}
			ticket, e := s.IssueDesktopTicket(ctx, p, execProject, start.MachineID, r.ID)
			if e != nil {
				t.Fatal(e)
			}
			a, e := s.ConsumeDesktopTicketFor(ctx, p, execProject, start.MachineID, r.ID, ticket.Token)
			if e != nil {
				t.Fatal(e)
			}
			viewer := terminalTestPrincipal(t, db, ctx, "viewer")
			v, _, e := s.CreateDesktop(ctx, viewer, execProject, start.MachineID, "view", "view")
			if e != nil {
				t.Fatal(e)
			}
			vd, _, e := s.DesktopDiscovery(ctx, viewer, execProject, start.MachineID, v.ID)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.CompleteDesktopDiscovery(ctx, cert, desktopResult(vd)); e != nil {
				t.Fatal(e)
			}
			vt, e := s.IssueDesktopTicket(ctx, viewer, execProject, start.MachineID, v.ID)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.ConsumeDesktopTicketFor(ctx, viewer, execProject, start.MachineID, v.ID, vt.Token); !errors.Is(e, ErrConflict) {
				t.Fatal("second machine stream", e)
			}
			switch cause {
			case "membership":
				_, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id='operator'`, execProject)
			case "auth":
				_, e = db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, p.SessionID)
			case "disabled":
				// Disabled directly in SQL, sessions left unrevoked (INS-02
				// defense in depth): the account itself must stop authorizing.
				_, e = db.ExecContext(ctx, `UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id=$1`, p.User.ID)
			case "certificate":
				_, e = db.ExecContext(ctx, `UPDATE node_certificates SET status='retired' WHERE node_id='node-a'`)
			case "generation":
				_, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('f',64) WHERE id='node-a'`)
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.CompleteDesktopDiscovery(ctx, cert, result); e == nil {
				t.Fatal("discovery replay bypassed revocation")
			}
			if cause == "membership" {
				if e = s.ReleaseDesktopAttachment(ctx, p, execProject, start.MachineID, r.ID, a.Identity.AttachmentID); e != nil {
					t.Fatal("demoted owner cannot release", e)
				}
				if _, e = s.RevokeDesktop(ctx, p, execProject, start.MachineID, r.ID); e != nil {
					t.Fatal("demoted owner cannot revoke", e)
				}
			}
			// Retired certificates are checked at node transport admission, not by the
			// browser-side stream check; the future broker must run both checks.
			if cause != "certificate" {
				if _, e = s.CheckDesktopAttachment(ctx, p, execProject, start.MachineID, r.ID, a.Identity.AttachmentID); e == nil {
					t.Fatal("stream check bypassed revocation")
				}
			}
		})
	}
}
func TestDesktopGrantCannotOutliveShortenedAuthentication(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	r, _, e := s.CreateDesktop(ctx, p, execProject, start.MachineID, "grant-expiry", "control")
	if e != nil {
		t.Fatal(e)
	}
	d, _, e := s.DesktopDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CompleteDesktopDiscovery(ctx, cert, desktopResult(d)); e != nil {
		t.Fatal(e)
	}
	ticket, e := s.IssueDesktopTicket(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	a, e := s.ConsumeDesktopTicketFor(ctx, p, execProject, start.MachineID, r.ID, ticket.Token)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_sessions SET expires_at=clock_timestamp()+interval '5 seconds' WHERE id=$1`, p.SessionID); e != nil {
		t.Fatal(e)
	}
	q := guestdesktop.Request{Version: 1, Action: "open", Identity: a.Identity, ExpiresAt: a.ExpiresAt}
	if _, e = s.AuthorizeDesktopRequest(ctx, p, execProject, start.MachineID, r.ID, q); !errors.Is(e, ErrConflict) {
		t.Fatal("grant outlived auth", e)
	}
	if _, e = s.RenewDesktopAttachment(ctx, p, execProject, start.MachineID, r.ID, a.Identity.AttachmentID); !errors.Is(e, ErrConflict) {
		t.Fatal("renewal bypassed shortened auth boundary", e)
	}
}

func TestDesktopExpiredLeaseCannotReviveAndTicketBudget(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	r, _, e := s.CreateDesktop(ctx, p, execProject, start.MachineID, "expired-lease", "control")
	if e != nil {
		t.Fatal(e)
	}
	d, _, e := s.DesktopDiscovery(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CompleteDesktopDiscovery(ctx, cert, desktopResult(d)); e != nil {
		t.Fatal(e)
	}
	first, e := s.IssueDesktopTicket(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.IssueDesktopTicket(ctx, p, execProject, start.MachineID, r.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.IssueDesktopTicket(ctx, p, execProject, start.MachineID, r.ID); !errors.Is(e, ErrQuotaExceeded) {
		t.Fatal("unbounded live tickets", e)
	}
	a, e := s.ConsumeDesktopTicketFor(ctx, p, execProject, start.MachineID, r.ID, first.Token)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE desktop_attachments SET created_at=clock_timestamp()-interval '35 seconds',leased_at=clock_timestamp()-interval '31 seconds',expires_at=clock_timestamp()-interval '2 seconds' WHERE id=$1`, a.Identity.AttachmentID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RenewDesktopAttachment(ctx, p, execProject, start.MachineID, r.ID, a.Identity.AttachmentID); !errors.Is(e, ErrConflict) {
		t.Fatal("expired lease revived", e)
	}
	if _, e = s.CheckDesktopAttachment(ctx, p, execProject, start.MachineID, r.ID, a.Identity.AttachmentID); !errors.Is(e, ErrConflict) {
		t.Fatal("expired lease authorized", e)
	}
	if e = s.ReleaseDesktopAttachment(ctx, p, execProject, start.MachineID, r.ID, a.Identity.AttachmentID); e != nil {
		t.Fatal(e)
	}
}
