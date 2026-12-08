//go:build integration

package httpapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"github.com/coder/websocket"
)

// closeFixture is a running machine in f.project with the desktop, terminal
// and file stream gateways enabled (no node is connected: every refusal under
// test happens before any node work). member is a second operator of the
// project; foreign is a user with no membership in it.
type closeFixture struct {
	*eventFixture
	machine      string
	store        *machines.Store
	cert         *x509.Certificate
	owner        auth.Principal
	member       auth.Principal
	memberToken  string
	foreignToken string
	stopDesktop  context.CancelFunc
}

func newCloseFixture(t *testing.T) *closeFixture {
	t.Helper()
	f, machine, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	f.handler.desktopBroker = desktoprelay.New(ctx)
	f.handler.desktopContext = ctx
	f.handler.desktopSlots = streamlimit.New(desktopStreamCapacity, streamlimit.DefaultShares())
	f.handler.fileStreamBroker = filestreamrelay.New(ctx)
	f.handler.fileStreamContext = ctx
	f.handler.fileStreamSlots = streamlimit.New(fileStreamCapacity, streamlimit.DefaultShares())
	// The database fixture's context ends after 45 s; these tests outlive it.
	long, end := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(end)
	f.ctx = long
	c := &closeFixture{eventFixture: f, machine: machine, store: f.handler.machines, stopDesktop: cancel}
	var der []byte
	if e := f.db.QueryRowContext(f.ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); e != nil {
		t.Fatal(e)
	}
	var e error
	if c.cert, e = x509.ParseCertificate(der); e != nil {
		t.Fatal(e)
	}
	if c.owner, e = f.service.Authenticate(f.ctx, f.token); e != nil {
		t.Fatal(e)
	}
	provision := func(action string, spec auth.ProvisionSpec, password string) auth.ProvisionReceipt {
		t.Helper()
		r, e := f.service.Provision(f.ctx, f.token, authzHex(t), action, spec, password)
		if e != nil {
			t.Fatal(action, e)
		}
		return r
	}
	const password = "long stream close password"
	memberID := provision("user.create", auth.ProvisionSpec{Email: "close-member@example.test"}, password).UserID
	foreignID := provision("user.create", auth.ProvisionSpec{Email: "close-foreign@example.test"}, password).UserID
	provision("member.set", auth.ProvisionSpec{ProjectID: f.project, UserID: memberID, Role: "operator"}, "")
	provision("project.create", auth.ProvisionSpec{Name: "Foreign", OwnerID: foreignID}, "")
	login := func(email string) string {
		t.Helper()
		r, e := f.service.Login(f.ctx, email, password)
		if e != nil {
			t.Fatal(email, e)
		}
		return r.SessionToken
	}
	c.memberToken, c.foreignToken = login("close-member@example.test"), login("close-foreign@example.test")
	if c.member, e = f.service.Authenticate(f.ctx, c.memberToken); e != nil {
		t.Fatal(e)
	}
	return c
}

// streamClosed dials an attach route, sends first (if any) and returns the
// close frame the gateway ends the stream with.
func (c *closeFixture) streamClosed(t *testing.T, path, protocol, token string, first []byte) websocket.CloseError {
	t.Helper()
	return c.streamClosedAfter(t, path, protocol, token, first, nil)
}

// streamClosedAfter runs between (if any) after the upgrade and before the
// ticket message: the window in which a session can change after the
// gateway's pre-upgrade check.
func (c *closeFixture) streamClosedAfter(t *testing.T, path, protocol, token string, first []byte, between func()) websocket.CloseError {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	headers := http.Header{"Origin": []string{c.server.URL}, "Cookie": []string{"agents-cloud-dev=" + token}}
	conn, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(c.server.URL, "http")+path, &websocket.DialOptions{HTTPHeader: headers, Subprotocols: []string{protocol}})
	if e != nil {
		t.Fatal("dial", path, e)
	}
	defer conn.CloseNow()
	if between != nil {
		between()
	}
	if first != nil {
		if e = conn.Write(ctx, websocket.MessageText, first); e != nil {
			t.Fatal(e)
		}
	}
	for {
		if _, _, e = conn.Read(ctx); e != nil {
			break
		}
	}
	var closed websocket.CloseError
	if !errors.As(e, &closed) {
		t.Fatalf("%s: stream ended without a close frame: %v", path, e)
	}
	return closed
}

// refused returns the HTTP answer of an upgrade the gateway refuses.
func (c *closeFixture) refused(t *testing.T, path, protocol, token string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	headers := http.Header{"Origin": []string{c.server.URL}, "Cookie": []string{"agents-cloud-dev=" + token}}
	conn, resp, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(c.server.URL, "http")+path, &websocket.DialOptions{HTTPHeader: headers, Subprotocols: []string{protocol}})
	if e == nil {
		conn.CloseNow()
		t.Fatalf("%s: upgrade accepted", path)
	}
	if resp == nil {
		t.Fatal(e)
	}
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func ticketMessage(token string) []byte {
	b, _ := json.Marshal(map[string]string{"ticket": token})
	return b
}

func wantClose(t *testing.T, got websocket.CloseError, want streamClose) {
	t.Helper()
	if got.Code != want.Code || got.Reason != want.Reason {
		t.Fatalf("close %d %q, want %d %q", got.Code, got.Reason, want.Code, want.Reason)
	}
}

// readyDesktop creates a discovered desktop session for p and issues a ticket.
func (c *closeFixture) readyDesktop(t *testing.T, p auth.Principal, key string) (string, string) {
	t.Helper()
	r, _, e := c.store.CreateDesktop(c.ctx, p, c.project, c.machine, key, "control")
	if e != nil {
		t.Fatal(e)
	}
	d, _, e := c.store.DesktopDiscovery(c.ctx, p, c.project, c.machine, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	h, _ := d.SHA256()
	result := guestdesktop.DiscoveryResult{Version: 1, Discovery: d, RequestSHA256: h, Epochs: guestdesktop.Epochs{GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32), DesktopEpoch: strings.Repeat("b", 32)}}
	if _, e = c.store.CompleteDesktopDiscovery(c.ctx, c.cert, result); e != nil {
		t.Fatal(e)
	}
	// At most 4 live desktop sessions per machine and per auth session.
	t.Cleanup(func() { c.store.RevokeDesktop(c.ctx, p, c.project, c.machine, r.ID) })
	return r.ID, c.desktopTicket(t, p, r.ID)
}
func (c *closeFixture) desktopTicket(t *testing.T, p auth.Principal, id string) string {
	t.Helper()
	ticket, e := c.store.IssueDesktopTicket(c.ctx, p, c.project, c.machine, id)
	if e != nil {
		t.Fatal(e)
	}
	return ticket.Token
}
func (c *closeFixture) desktopAttach(id string) string {
	return "/v1/projects/" + c.project + "/machines/" + c.machine + "/desktops/" + id + "/attach"
}
func TestDesktopGatewayTypedCloseReasons(t *testing.T) {
	c := newCloseFixture(t)
	browser := desktoprelay.BrowserProtocol
	t.Run("invalid_message", func(t *testing.T) {
		id, _ := c.readyDesktop(t, c.owner, "invalid")
		wantClose(t, c.streamClosed(t, c.desktopAttach(id), browser, c.token, []byte("not json")), closeInvalidMessage)
	})
	t.Run("invalid_message_when_no_ticket_arrives", func(t *testing.T) {
		id, _ := c.readyDesktop(t, c.owner, "silent")
		start := time.Now()
		wantClose(t, c.streamClosed(t, c.desktopAttach(id), browser, c.token, nil), closeInvalidMessage)
		if waited := time.Since(start); waited < 4*time.Second || waited > 8*time.Second {
			t.Fatal("ticket wait bound", waited)
		}
	})
	t.Run("unauthorized_is_one_reason_for_garbage_foreign_and_other_session_tickets", func(t *testing.T) {
		id, own := c.readyDesktop(t, c.owner, "target")
		otherID, otherOwn := c.readyDesktop(t, c.owner, "other-own")
		memberID, memberTicket := c.readyDesktop(t, c.member, "member")
		for name, ticket := range map[string]string{
			"garbage":           "not-a-ticket",
			"well_formed":       strings.Repeat("A", 43),
			"other_user":        memberTicket,
			"other_own_session": otherOwn,
		} {
			got := c.streamClosed(t, c.desktopAttach(id), browser, c.token, ticketMessage(ticket))
			if got.Code != closeUnauthorized.Code || got.Reason != closeUnauthorized.Reason {
				t.Fatalf("%s: close %d %q", name, got.Code, got.Reason)
			}
		}
		// Refused tickets were not consumed: each still attaches its own
		// session (the store consume is the oracle; release keeps the
		// machine free for the next one).
		for _, tc := range []struct {
			p      auth.Principal
			id, tk string
		}{{c.member, memberID, memberTicket}, {c.owner, otherID, otherOwn}, {c.owner, id, own}} {
			a, e := c.store.ConsumeDesktopTicketFor(c.ctx, tc.p, c.project, c.machine, tc.id, tc.tk)
			if e != nil {
				t.Fatal("refused ticket was consumed", e)
			}
			if e = c.store.ReleaseDesktopAttachment(c.ctx, tc.p, c.project, c.machine, tc.id, a.Identity.AttachmentID); e != nil {
				t.Fatal(e)
			}
		}
	})
	t.Run("attachment_busy_for_any_session_on_the_machine_and_ticket_kept", func(t *testing.T) {
		liveID, liveTicket := c.readyDesktop(t, c.owner, "live")
		a, e := c.store.ConsumeDesktopTicketFor(c.ctx, c.owner, c.project, c.machine, liveID, liveTicket)
		if e != nil {
			t.Fatal(e)
		}
		ownID, ownTicket := c.readyDesktop(t, c.owner, "busy-own")
		memberID, memberTicket := c.readyDesktop(t, c.member, "busy-member")
		wantClose(t, c.streamClosed(t, c.desktopAttach(ownID), browser, c.token, ticketMessage(ownTicket)), closeAttachmentBusy)
		wantClose(t, c.streamClosed(t, c.desktopAttach(memberID), browser, c.memberToken, ticketMessage(memberTicket)), closeAttachmentBusy)
		if e = c.store.ReleaseDesktopAttachment(c.ctx, c.owner, c.project, c.machine, liveID, a.Identity.AttachmentID); e != nil {
			t.Fatal(e)
		}
		// The busy refusal did not consume the presented ticket.
		b, e := c.store.ConsumeDesktopTicketFor(c.ctx, c.member, c.project, c.machine, memberID, memberTicket)
		if e != nil {
			t.Fatal("busy refusal consumed the ticket", e)
		}
		if e = c.store.ReleaseDesktopAttachment(c.ctx, c.member, c.project, c.machine, memberID, b.Identity.AttachmentID); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("ticket_used", func(t *testing.T) {
		id, ticket := c.readyDesktop(t, c.owner, "used")
		a, e := c.store.ConsumeDesktopTicketFor(c.ctx, c.owner, c.project, c.machine, id, ticket)
		if e != nil {
			t.Fatal(e)
		}
		if e = c.store.ReleaseDesktopAttachment(c.ctx, c.owner, c.project, c.machine, id, a.Identity.AttachmentID); e != nil {
			t.Fatal(e)
		}
		wantClose(t, c.streamClosed(t, c.desktopAttach(id), browser, c.token, ticketMessage(ticket)), closeTicketUsed)
	})
	t.Run("ticket_expired", func(t *testing.T) {
		id, ticket := c.readyDesktop(t, c.owner, "expired")
		if _, e := c.db.ExecContext(c.ctx, `UPDATE desktop_tickets SET issued_at=clock_timestamp()-interval '20 seconds',expires_at=clock_timestamp()-interval '1 second' WHERE desktop_id=$1`, id); e != nil {
			t.Fatal(e)
		}
		wantClose(t, c.streamClosed(t, c.desktopAttach(id), browser, c.token, ticketMessage(ticket)), closeTicketExpired)
	})
	// Revocation, expiry, a runtime change and a lost role are refused by the
	// pre-upgrade check with the unchanged HTTP 403. The typed reason covers
	// the window between that check and the ticket (for example Close access
	// from another tab while this one connects).
	mutations := []struct {
		name   string
		want   streamClose
		p      auth.Principal
		token  string
		mutate func(t *testing.T, id string)
	}{
		{"revoked", closeRevoked, c.owner, c.token, func(t *testing.T, id string) {
			if _, e := c.store.RevokeDesktop(c.ctx, c.owner, c.project, c.machine, id); e != nil {
				t.Fatal(e)
			}
		}},
		{"session_ended", closeSessionEnded, c.owner, c.token, func(t *testing.T, id string) {
			if _, e := c.db.ExecContext(c.ctx, `UPDATE desktop_sessions SET created_at=created_at-interval '40 minutes',expires_at=expires_at-interval '40 minutes',discovery_expires_at=discovery_expires_at-interval '40 minutes' WHERE id=$1`, id); e != nil {
				t.Fatal(e)
			}
		}},
		{"generation_mismatch", closeGenerationMismatch, c.owner, c.token, func(t *testing.T, id string) {
			// Rebind the session to another machine generation, keeping its
			// discovery proof self-consistent, as if the machine restarted.
			r, e := c.store.GetDesktop(c.ctx, c.owner, c.project, c.machine, id)
			if e != nil {
				t.Fatal(e)
			}
			d := r.Discovery
			d.MachineGeneration++
			h, _ := d.SHA256()
			result := *r.Result
			result.Discovery, result.RequestSHA256 = d, h
			rawD, _ := json.Marshal(d)
			rawR, _ := json.Marshal(result)
			if _, e = c.db.ExecContext(c.ctx, `UPDATE desktop_sessions SET discovery=$2,discovery_result=$3 WHERE id=$1`, id, string(rawD), string(rawR)); e != nil {
				t.Fatal(e)
			}
		}},
		{"membership_loss_is_unauthorized_even_with_an_expired_ticket", closeUnauthorized, c.member, c.memberToken, func(t *testing.T, id string) {
			// The store's own authorization fails first, so the expired
			// ticket is not revealed.
			if _, e := c.db.ExecContext(c.ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id=$2`, c.project, c.member.User.ID); e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() {
				c.db.ExecContext(c.ctx, `UPDATE project_memberships SET role='operator' WHERE project_id=$1 AND user_id=$2`, c.project, c.member.User.ID)
			})
			if _, e := c.db.ExecContext(c.ctx, `UPDATE desktop_tickets SET issued_at=clock_timestamp()-interval '20 seconds',expires_at=clock_timestamp()-interval '1 second' WHERE desktop_id=$1`, id); e != nil {
				t.Fatal(e)
			}
		}},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			id, ticket := c.readyDesktop(t, m.p, m.name)
			wantClose(t, c.streamClosedAfter(t, c.desktopAttach(id), browser, m.token, ticketMessage(ticket), func() { m.mutate(t, id) }), m.want)
			if status, body := c.refused(t, c.desktopAttach(id), browser, m.token); status != 403 || strings.TrimSpace(body) != `{"error":"desktop_denied"}` {
				t.Fatalf("pre-upgrade answer %d %q", status, body)
			}
		})
	}
}

// Stopping the gateway closes an attached-but-waiting stream with
// server_shutdown instead of dropping it.
func TestDesktopGatewayShutdownIsTyped(t *testing.T) {
	c := newCloseFixture(t)
	id, _ := c.readyDesktop(t, c.owner, "shutdown")
	go func() { time.Sleep(500 * time.Millisecond); c.stopDesktop() }()
	start := time.Now()
	wantClose(t, c.streamClosed(t, c.desktopAttach(id), desktoprelay.BrowserProtocol, c.token, nil), closeServerShutdown)
	if time.Since(start) > 3*time.Second {
		t.Fatal("shutdown close took", time.Since(start))
	}
}

// Refusals before the upgrade keep their HTTP answers, and a foreign or
// unknown resource is indistinguishable for every browser stream gateway.
func TestBrowserStreamPreUpgradeRefusalsAreIndistinguishable(t *testing.T) {
	c := newCloseFixture(t)
	desktopID, _ := c.readyDesktop(t, c.owner, "pre-upgrade")
	terminalID, _ := c.readyTerminal(t, c.owner, "pre-upgrade")
	transferID, _ := c.readyTransfer(t, c.owner, "pre-upgrade")
	unknown := strings.Repeat("f", 32)
	base := "/v1/projects/" + c.project + "/machines/" + c.machine
	for _, g := range []struct {
		name, existing, missing, protocol, body string
	}{
		{"desktop", base + "/desktops/" + desktopID + "/attach", base + "/desktops/" + unknown + "/attach", desktoprelay.BrowserProtocol, `{"error":"desktop_denied"}`},
		{"terminal", base + "/terminals/" + terminalID + "/attach", base + "/terminals/" + unknown + "/attach", terminalProtocol, `{"error":"terminal_denied"}`},
		{"file", base + "/file-transfers/" + transferID + "/stream", base + "/file-transfers/" + unknown + "/stream", filestreamrelay.BrowserProtocol, `{"error":"file_transfer_denied"}`},
	} {
		// The member is authorized for the machine but not for another
		// user's session; the foreign user is not a project member.
		for _, token := range []string{c.memberToken, c.foreignToken} {
			s1, b1 := c.refused(t, g.existing, g.protocol, token)
			s2, b2 := c.refused(t, g.missing, g.protocol, token)
			if s1 != 403 || s1 != s2 || b1 != b2 || strings.TrimSpace(b1) != g.body {
				t.Fatalf("%s: existing %d %q, unknown %d %q", g.name, s1, b1, s2, b2)
			}
		}
		if s, b := c.refused(t, g.existing, g.protocol, "forged-session"); s != 403 || strings.TrimSpace(b) != g.body {
			t.Fatalf("%s: forged cookie %d %q", g.name, s, b)
		}
	}
}

func (c *closeFixture) readyTerminal(t *testing.T, p auth.Principal, key string) (string, string) {
	t.Helper()
	r, _, e := c.store.CreateTerminal(c.ctx, p, c.project, c.machine, key, guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 60000, MaxLifetimeMS: 3600000})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.store.BindTerminalEpoch(c.ctx, p, c.project, c.machine, r.ID, strings.Repeat("a", 32)); e != nil {
		t.Fatal(e)
	}
	// At most 4 live terminals per machine and per auth session.
	t.Cleanup(func() { c.store.CloseTerminal(c.ctx, p, c.project, c.machine, r.ID) })
	return r.ID, c.terminalTicket(t, p, r.ID)
}
func (c *closeFixture) terminalTicket(t *testing.T, p auth.Principal, id string) string {
	t.Helper()
	ticket, e := c.store.IssueTerminalTicket(c.ctx, p, c.project, c.machine, id, "control")
	if e != nil {
		t.Fatal(e)
	}
	return ticket.Token
}
func (c *closeFixture) terminalAttach(id string) string {
	return "/v1/projects/" + c.project + "/machines/" + c.machine + "/terminals/" + id + "/attach"
}

func TestTerminalGatewayTypedCloseReasons(t *testing.T) {
	c := newCloseFixture(t)
	t.Run("invalid_message", func(t *testing.T) {
		id, _ := c.readyTerminal(t, c.owner, "invalid")
		wantClose(t, c.streamClosed(t, c.terminalAttach(id), terminalProtocol, c.token, []byte(`{"ticket":"x","extra":1}`)), closeInvalidMessage)
	})
	t.Run("read_limit_refuses_before_decode", func(t *testing.T) {
		// The browser socket's 8 KiB read limit refuses a larger frame while
		// reading it, before terminalDecode buffers and parses it (SEC-14); a
		// frame at the limit still reaches the ticket check.
		id, _ := c.readyTerminal(t, c.owner, "read-limit")
		frame := func(size int) []byte {
			b := ticketMessage(strings.Repeat("A", 43))
			return append(b, bytes.Repeat([]byte(" "), size-len(b))...)
		}
		if got := c.streamClosed(t, c.terminalAttach(id), terminalProtocol, c.token, frame(8192)); got.Code != closeUnauthorized.Code || got.Reason != closeUnauthorized.Reason {
			t.Fatalf("frame at the limit: close %d %q", got.Code, got.Reason)
		}
		if got := c.streamClosed(t, c.terminalAttach(id), terminalProtocol, c.token, frame(8193)); got.Code != websocket.StatusMessageTooBig {
			t.Fatalf("frame above the limit: close %d %q, want the read limit", got.Code, got.Reason)
		}
	})
	t.Run("unauthorized_is_one_reason_for_garbage_foreign_and_other_terminal_tickets", func(t *testing.T) {
		id, own := c.readyTerminal(t, c.owner, "target")
		otherID, otherOwn := c.readyTerminal(t, c.owner, "other-own")
		memberID, memberTicket := c.readyTerminal(t, c.member, "member")
		for name, ticket := range map[string]string{"garbage": "x", "well_formed": strings.Repeat("A", 43), "other_user": memberTicket, "other_own_terminal": otherOwn} {
			got := c.streamClosed(t, c.terminalAttach(id), terminalProtocol, c.token, ticketMessage(ticket))
			if got.Code != closeUnauthorized.Code || got.Reason != closeUnauthorized.Reason {
				t.Fatalf("%s: close %d %q", name, got.Code, got.Reason)
			}
		}
		for _, tc := range []struct {
			p      auth.Principal
			id, tk string
		}{{c.member, memberID, memberTicket}, {c.owner, otherID, otherOwn}, {c.owner, id, own}} {
			a, e := c.store.ConsumeTerminalTicketFor(c.ctx, tc.p, c.project, c.machine, tc.id, tc.tk)
			if e != nil {
				t.Fatal("refused ticket was consumed", e)
			}
			if e = c.store.ReleaseTerminalAttachment(c.ctx, tc.p, c.project, c.machine, tc.id, a.ID); e != nil {
				t.Fatal(e)
			}
		}
	})
	t.Run("attachment_busy_and_ticket_kept", func(t *testing.T) {
		id, first := c.readyTerminal(t, c.owner, "busy")
		a, e := c.store.ConsumeTerminalTicketFor(c.ctx, c.owner, c.project, c.machine, id, first)
		if e != nil {
			t.Fatal(e)
		}
		second := c.terminalTicket(t, c.owner, id)
		wantClose(t, c.streamClosed(t, c.terminalAttach(id), terminalProtocol, c.token, ticketMessage(second)), closeAttachmentBusy)
		if e = c.store.ReleaseTerminalAttachment(c.ctx, c.owner, c.project, c.machine, id, a.ID); e != nil {
			t.Fatal(e)
		}
		if _, e = c.store.ConsumeTerminalTicketFor(c.ctx, c.owner, c.project, c.machine, id, second); e != nil {
			t.Fatal("busy refusal consumed the ticket", e)
		}
	})
	t.Run("ticket_used", func(t *testing.T) {
		id, ticket := c.readyTerminal(t, c.owner, "used")
		a, e := c.store.ConsumeTerminalTicketFor(c.ctx, c.owner, c.project, c.machine, id, ticket)
		if e != nil {
			t.Fatal(e)
		}
		if e = c.store.ReleaseTerminalAttachment(c.ctx, c.owner, c.project, c.machine, id, a.ID); e != nil {
			t.Fatal(e)
		}
		wantClose(t, c.streamClosed(t, c.terminalAttach(id), terminalProtocol, c.token, ticketMessage(ticket)), closeTicketUsed)
	})
	t.Run("ticket_expired", func(t *testing.T) {
		id, ticket := c.readyTerminal(t, c.owner, "expired")
		if _, e := c.db.ExecContext(c.ctx, `UPDATE terminal_tickets SET issued_at=clock_timestamp()-interval '20 seconds',expires_at=clock_timestamp()-interval '1 second' WHERE terminal_id=$1`, id); e != nil {
			t.Fatal(e)
		}
		wantClose(t, c.streamClosed(t, c.terminalAttach(id), terminalProtocol, c.token, ticketMessage(ticket)), closeTicketExpired)
	})
	t.Run("session_ended", func(t *testing.T) {
		id, ticket := c.readyTerminal(t, c.owner, "ended")
		if _, e := c.store.CloseTerminal(c.ctx, c.owner, c.project, c.machine, id); e != nil {
			t.Fatal(e)
		}
		wantClose(t, c.streamClosed(t, c.terminalAttach(id), terminalProtocol, c.token, ticketMessage(ticket)), closeSessionEnded)
	})
	t.Run("generation_mismatch", func(t *testing.T) {
		// The pre-upgrade check refuses a changed runtime with 403; the typed
		// reason covers a change after the upgrade.
		id, ticket := c.readyTerminal(t, c.owner, "generation")
		wantClose(t, c.streamClosedAfter(t, c.terminalAttach(id), terminalProtocol, c.token, ticketMessage(ticket), func() {
			if _, e := c.db.ExecContext(c.ctx, `UPDATE terminal_sessions SET machine_generation=machine_generation+1 WHERE id=$1`, id); e != nil {
				t.Fatal(e)
			}
		}), closeGenerationMismatch)
		if status, body := c.refused(t, c.terminalAttach(id), terminalProtocol, c.token); status != 403 || strings.TrimSpace(body) != `{"error":"terminal_denied"}` {
			t.Fatalf("pre-upgrade answer %d %q", status, body)
		}
	})
}

// readyTransfer brings an upload to "allocated" and issues its ticket.
func (c *closeFixture) readyTransfer(t *testing.T, p auth.Principal, key string) (string, string) {
	t.Helper()
	input := machines.FileTransferInput{Action: "put", Name: "close.bin", Size: 1024, ContentSHA256: strings.Repeat("a", 64)}
	r, _, e := c.store.CreateFileTransfer(c.ctx, p, c.project, c.machine, key, input)
	if e != nil {
		t.Fatal(e)
	}
	d, _, e := c.store.FileTransferDiscovery(c.ctx, p, c.project, c.machine, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := d.SHA256()
	proof := fs.DiscoveryResult{Version: 2, Discovery: d, RequestSHA256: hash, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("b", 32)}
	if r, e = c.store.CompleteFileTransferDiscovery(c.ctx, c.cert, proof); e != nil {
		t.Fatal(e)
	}
	command := *r.Command
	hash, _ = command.SHA256()
	descriptor := fs.Descriptor{Version: 2, TransferID: r.ID, CommandSHA256: hash, Size: command.Size, ContentSHA256: command.ContentSHA256}
	if _, _, e = c.store.AuthorizeFileTransfer(c.ctx, p, c.project, c.machine, r.ID, executiongrant.FileStreamPrepareScope, ""); e != nil {
		t.Fatal(e)
	}
	if r, e = c.store.CompleteFileTransferStatus(c.ctx, c.cert, executiongrant.FileStreamPrepareScope, fs.Status{Command: command, State: "reserved", Descriptor: &descriptor}); e != nil || r.Phase != "allocated" {
		t.Fatal("allocate", e)
	}
	ticket, e := c.store.IssueFileTransferTicket(c.ctx, p, c.project, c.machine, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.endTransfer(t, r.ID) })
	return r.ID, ticket.Ticket
}

// endTransfer marks a test transfer canceled: a machine admits one active
// transfer at a time, and release would need a node.
func (c *closeFixture) endTransfer(t *testing.T, id string) {
	t.Helper()
	if _, e := c.db.ExecContext(c.ctx, `UPDATE file_transfers SET body=jsonb_set(body,'{phase}','"canceled"') WHERE id=$1`, id); e != nil {
		t.Fatal(e)
	}
}
func (c *closeFixture) transferTicketKept(t *testing.T, id string) bool {
	t.Helper()
	var kept bool
	if e := c.db.QueryRowContext(c.ctx, `SELECT ticket_hash IS NOT NULL AND attachment_id IS NULL FROM file_transfers WHERE id=$1`, id).Scan(&kept); e != nil {
		t.Fatal(e)
	}
	return kept
}
func (c *closeFixture) transferStream(id string) string {
	return "/v1/projects/" + c.project + "/machines/" + c.machine + "/file-transfers/" + id + "/stream"
}

func TestFileStreamGatewayTypedCloseReasons(t *testing.T) {
	c := newCloseFixture(t)
	browser := filestreamrelay.BrowserProtocol
	t.Run("invalid_message", func(t *testing.T) {
		id, _ := c.readyTransfer(t, c.owner, "invalid")
		wantClose(t, c.streamClosed(t, c.transferStream(id), browser, c.token, []byte("[]")), closeInvalidMessage)
	})
	t.Run("unauthorized_for_garbage_and_other_user_tickets", func(t *testing.T) {
		// One active transfer per machine: the member's transfer is ended
		// (its ticket stays issued) before the owner's is admitted.
		memberID, memberTicket := c.readyTransfer(t, c.member, "member")
		c.endTransfer(t, memberID)
		id, _ := c.readyTransfer(t, c.owner, "target")
		for name, ticket := range map[string]string{"garbage": "x", "well_formed": strings.Repeat("A", 43), "other_user": memberTicket} {
			got := c.streamClosed(t, c.transferStream(id), browser, c.token, ticketMessage(ticket))
			if got.Code != closeUnauthorized.Code || got.Reason != closeUnauthorized.Reason {
				t.Fatalf("%s: close %d %q", name, got.Code, got.Reason)
			}
		}
		if !c.transferTicketKept(t, memberID) || !c.transferTicketKept(t, id) {
			t.Fatal("a refused attempt consumed a ticket")
		}
	})
	t.Run("attachment_busy", func(t *testing.T) {
		id, ticket := c.readyTransfer(t, c.owner, "busy")
		if _, e := c.db.ExecContext(c.ctx, `UPDATE file_transfers SET attachment_id=repeat('9',32),attachment_expires_at=clock_timestamp()+interval '20 seconds' WHERE id=$1`, id); e != nil {
			t.Fatal(e)
		}
		wantClose(t, c.streamClosed(t, c.transferStream(id), browser, c.token, ticketMessage(ticket)), closeAttachmentBusy)
	})
	t.Run("ticket_expired", func(t *testing.T) {
		id, ticket := c.readyTransfer(t, c.owner, "expired")
		if _, e := c.db.ExecContext(c.ctx, `UPDATE file_transfers SET ticket_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, id); e != nil {
			t.Fatal(e)
		}
		wantClose(t, c.streamClosed(t, c.transferStream(id), browser, c.token, ticketMessage(ticket)), closeTicketExpired)
	})
}
