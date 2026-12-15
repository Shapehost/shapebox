//go:build integration

package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/machines"
)

func gatewayMember(t *testing.T, f *eventFixture, project, role string) (string, func()) {
	t.Helper()
	const password = "ordinary gateway member password"
	provision := func(action string, spec auth.ProvisionSpec, pw string) auth.ProvisionReceipt {
		t.Helper()
		receipt, err := f.service.Provision(f.ctx, f.token, authzHex(t), action, spec, pw)
		if err != nil {
			t.Fatal(action, err)
		}
		return receipt
	}
	const email = "member@example.test"
	user := provision("user.create", auth.ProvisionSpec{Email: email}, password)
	provision("member.set", auth.ProvisionSpec{ProjectID: project, UserID: user.UserID, Role: role}, "")
	login, err := f.service.Login(f.ctx, email, password)
	if err != nil {
		t.Fatal(err)
	}
	return login.SessionToken, func() {
		provision("member.remove", auth.ProvisionSpec{ProjectID: project, UserID: user.UserID}, "")
	}
}

func gatewayOperatorForDemotion(t *testing.T, f *eventFixture) (string, func()) {
	t.Helper()
	token, _ := gatewayMember(t, f, f.project, "operator")
	principal, err := f.service.Authenticate(f.ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	return token, func() {
		t.Helper()
		spec := auth.ProvisionSpec{ProjectID: f.project, UserID: principal.User.ID, Role: "viewer"}
		if _, err := f.service.Provision(f.ctx, f.token, authzHex(t), "member.set", spec, ""); err != nil {
			t.Fatal(err)
		}
	}
}

func checkTicketDenied(t *testing.T, f *eventFixture, path, token, body string) {
	t.Helper()
	var out map[string]string
	terminalPOST(t, f, path+"/tickets", token, body, 403, &out)
	if len(out) != 1 || out["error"] != "unauthorized" {
		t.Fatal("unexpected ticket denial")
	}
}

func checkForeignGateway(t *testing.T, f *eventFixture, path, body, suffix, protocol, denial string) {
	t.Helper()
	const email, password = "foreign@example.test", "foreign gateway user password"
	user, err := f.service.Provision(f.ctx, f.token, authzHex(t), "user.create", auth.ProvisionSpec{Email: email}, password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.Provision(f.ctx, f.token, authzHex(t), "project.create", auth.ProvisionSpec{Name: "Other project", OwnerID: user.UserID}, ""); err != nil {
		t.Fatal(err)
	}
	login, err := f.service.Login(f.ctx, email, password)
	if err != nil {
		t.Fatal(err)
	}
	headers := http.Header{"Origin": {f.server.URL}, "Cookie": {"shapebox-dev=" + login.SessionToken}}
	check := func(resp *http.Response, code string) {
		t.Helper()
		if resp == nil {
			t.Fatal("missing denial response")
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
		if err != nil || resp.StatusCode != 403 || strings.TrimSpace(string(data)) != `{"error":"`+code+`"}` {
			t.Fatalf("expected generic %s rejection, status %d, read error %v", code, resp.StatusCode, err)
		}
	}
	for _, target := range []string{path, path[:strings.LastIndex(path, "/")+1] + authzHex(t)} {
		req, err := http.NewRequestWithContext(f.ctx, http.MethodGet, f.server.URL+target, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = headers.Clone()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		check(resp, "unauthorized")
		checkTicketDenied(t, f, target, login.SessionToken, body)
		c, resp, err := websocket.Dial(f.ctx, "ws"+strings.TrimPrefix(f.server.URL, "http")+target+suffix, &websocket.DialOptions{HTTPHeader: headers, Subprotocols: []string{protocol}})
		if c != nil {
			c.CloseNow()
			t.Fatal("foreign upgrade succeeded")
		}
		if err == nil {
			t.Fatal("expected a rejected upgrade")
		}
		check(resp, denial)
	}
}

// Send no input after permission loss. The gateway must recheck the idle connection itself.
func checkIdleRevocation(t *testing.T, f *eventFixture, c *websocket.Conn, revoke func(), path, token, body string) {
	t.Helper()
	start := time.Now()
	revoke()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	_, _, err := c.Read(ctx)
	elapsed := time.Since(start)
	var closed websocket.CloseError
	if !errors.As(err, &closed) || closed.Code != 4401 || closed.Reason != "unauthorized" {
		t.Fatalf("expected 4401 unauthorized after permission loss, got %v", err)
	}
	if _, err = f.service.Authenticate(f.ctx, token); err != nil {
		t.Fatal("expected login to remain valid", err)
	}
	checkTicketDenied(t, f, path, token, body)
	t.Logf("permission loss to 4401 unauthorized in %s, next ticket HTTP 403", elapsed)
}

// A successful upgrade must not freeze membership until the first frame.
// Both gateway protocols take a text JSON ticket as their first message.
func checkRemovalBeforeTicket(t *testing.T, f *eventFixture, path, token, ticket, protocol, body string, remove func()) {
	t.Helper()
	if ticket == "" {
		t.Fatal("expected an issued ticket")
	}
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	headers := http.Header{"Origin": {f.server.URL}, "Cookie": {"shapebox-dev=" + token}}
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(f.server.URL, "http")+path+"/attach", &websocket.DialOptions{HTTPHeader: headers, Subprotocols: []string{protocol}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	remove()
	if err := terminalWrite(ctx, c, map[string]string{"ticket": ticket}); err != nil {
		t.Fatal(err)
	}
	_, _, err = c.Read(ctx)
	var closed websocket.CloseError
	if !errors.As(err, &closed) || closed.Code != 4401 || closed.Reason != "unauthorized" {
		t.Fatalf("expected 4401 unauthorized before any stream data, got %v", err)
	}
	if _, err := f.service.Authenticate(ctx, token); err != nil {
		t.Fatal("expected login to remain valid", err)
	}
	checkTicketDenied(t, f, path, token, body)
}

func TestTerminalGatewayMembershipRemoval(t *testing.T) {
	t.Run("before_ticket", func(t *testing.T) { testTerminalMembershipRemoval(t, true) })
	t.Run("active", func(t *testing.T) { testTerminalMembershipRemoval(t, false) })
}

func testTerminalMembershipRemoval(t *testing.T, beforeTicket bool) {
	f, machine, ctx, exchanges, _ := terminalGatewayFixture(t)
	token, remove := gatewayMember(t, f, f.project, "operator")
	base := "/v1/projects/" + f.project + "/machines/" + machine + "/terminals"
	var created struct {
		Terminal machines.TerminalSession `json:"terminal"`
	}
	terminalPOST(t, f, base, token, `{"key":"gateway","open_spec":{"rows":24,"cols":80,"idle_timeout_ms":60000,"max_lifetime_ms":120000}}`, 202, &created)
	path := base + "/" + created.Terminal.ID
	const body = `{"mode":"control"}`
	if !beforeTicket {
		checkForeignGateway(t, f, path, body, "/attach", terminalProtocol, "terminal_denied")
	}
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	terminalPOST(t, f, path+"/tickets", token, body, 201, &ticket)
	if beforeTicket {
		before := exchanges.Load()
		checkRemovalBeforeTicket(t, f, path, token, ticket.Ticket, terminalProtocol, body, remove)
		var untouched bool
		if err := f.db.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(consumed_at IS NULL AND attachment_id IS NULL)
 FROM terminal_tickets WHERE terminal_id=$1`, created.Terminal.ID).Scan(&untouched); err != nil || !untouched {
			t.Fatal("expected the original terminal ticket to remain unconsumed", err)
		}
		var noLease bool
		if err := f.db.QueryRowContext(ctx, `SELECT attachment_id IS NULL AND attachment_expires_at IS NULL
 FROM terminal_sessions WHERE id=$1`, created.Terminal.ID).Scan(&noLease); err != nil || !noLease {
			t.Fatal("expected no terminal attachment lease", err)
		}
		if exchanges.Load() != before {
			t.Fatal("revoked ticket dispatched a node request")
		}
		return
	}
	c := terminalBrowser(t, f, path, token, ticket.Ticket)
	var opened guestpty.Result
	if err := terminalRead(ctx, c, &opened); err != nil || opened.Status != "running" {
		t.Fatal("expected active terminal", err)
	}
	before := exchanges.Load()
	checkIdleRevocation(t, f, c, remove, path, token, body)
	if exchanges.Load() != before {
		t.Fatal("revocation dispatched another node request")
	}
}
