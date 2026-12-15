//go:build integration

package httpapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDesktopHTTPOriginSessionCSRFAndNodeBoundary(t *testing.T) {
	f := newEventFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.handler.desktopBroker = desktoprelay.New(ctx)
	f.handler.desktopContext = ctx
	f.handler.desktopSlots = streamlimit.New(desktopStreamCapacity, streamlimit.DefaultShares())
	f.handler.machines = machines.NewStore(f.db)
	path := "/v1/projects/" + f.project + "/machines/" + strings.Repeat("a", 32) + "/desktops"
	for _, tc := range []struct {
		origin, cookie, csrf string
		want                 int
	}{{"", f.token, auth.CSRF(f.token), 403}, {"https://other.example", f.token, auth.CSRF(f.token), 403}, {f.server.URL, "", auth.CSRF(f.token), 401}, {f.server.URL, f.token, "", 403}} {
		r, _ := http.NewRequest("POST", f.server.URL+path, strings.NewReader(`{"key":"x","mode":"view"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("X-CSRF-Token", tc.csrf)
		r.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: tc.cookie})
		resp, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatal(resp.StatusCode, tc.want)
		}
	}
	terminalPOST(t, f, path, f.token, `{"key":"x","mode":"view","agent_epoch":"forged"}`, 400, nil)
	for _, suffix := range []string{"desktop-relay", "desktop-data"} {
		r, _ := http.NewRequest("GET", f.server.URL+"/v1/nodes/"+suffix, nil)
		protocol := desktoprelay.ControlProtocol
		if suffix == "desktop-data" {
			protocol = desktoprelay.DataProtocol
		}
		r.Header.Set("Sec-WebSocket-Protocol", protocol)
		resp, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatal("node stream without mTLS", resp.StatusCode)
		}
	}
}
func desktopTestServer(c net.Conn, input chan<- []byte) {
	defer c.Close()
	read := func(n int) error { _, e := io.ReadFull(c, make([]byte, n)); return e }
	if _, e := c.Write([]byte("RFB 003.008\n")); e != nil {
		return
	}
	if read(12) != nil {
		return
	}
	if _, e := c.Write([]byte{1, 1}); e != nil {
		return
	}
	if read(1) != nil {
		return
	}
	if _, e := c.Write([]byte{0, 0, 0, 0}); e != nil {
		return
	}
	if read(1) != nil {
		return
	}
	init := make([]byte, 24)
	binary.BigEndian.PutUint16(init, 1280)
	binary.BigEndian.PutUint16(init[2:], 800)
	copy(init[4:], []byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0})
	if _, e := c.Write(init); e != nil {
		return
	}
	key := make([]byte, 8)
	if _, e := io.ReadFull(c, key); e == nil {
		input <- key
	}
	io.Copy(io.Discard, c)
}
func desktopTestBrowser(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	read := func(n int) {
		t.Helper()
		if _, e := io.ReadFull(c, make([]byte, n)); e != nil {
			t.Fatal(e)
		}
	}
	write := func(b []byte) {
		t.Helper()
		if _, e := c.Write(b); e != nil {
			t.Fatal(e)
		}
	}
	read(12)
	write([]byte("RFB 003.008\n"))
	read(2)
	write([]byte{1})
	read(4)
	write([]byte{1})
	read(24)
	c.SetDeadline(time.Time{})
}
func TestDesktopGatewayOneUseModeAndIndependentRevocation(t *testing.T) {
	for _, mode := range []string{"view", "control", "control_delete", "control_busy", "control_expiry", "view_membership", "view_removed_before_ticket", "control_demotion"} {
		t.Run(mode, func(t *testing.T) {
			deleteMode := mode == "control_delete"
			busyMode := mode == "control_busy"
			expiryMode := mode == "control_expiry"
			timeout := 20 * time.Second
			if expiryMode {
				if os.Getenv("SHAPEBOX_DESKTOP_LEASE_EXPIRY") != "1" {
					t.Skip("set SHAPEBOX_DESKTOP_LEASE_EXPIRY=1 to wait for the full desktop lease")
				}
				timeout = 45 * time.Second
			}
			if deleteMode || busyMode || expiryMode {
				mode = "control"
			}
			f, machine, _ := terminalRunningFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			broker := desktoprelay.New(ctx)
			f.handler.desktopBroker = broker
			f.handler.desktopContext = ctx
			f.handler.desktopSlots = streamlimit.New(desktopStreamCapacity, streamlimit.DefaultShares())
			var der []byte
			if e := f.db.QueryRowContext(f.ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); e != nil {
				t.Fatal(e)
			}
			cert, e := x509.ParseCertificate(der)
			if e != nil {
				t.Fatal(e)
			}
			input := make(chan []byte, 1)
			// This is an authenticated-store/gateway protocol test with a simulated node
			// transport. Actual TLS client-certificate qualification is a separate gate.
			nodeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{desktoprelay.ControlProtocol}})
				if e == nil {
					broker.ServeNode(r.Context(), "node-a", cert, c, func(context.Context) error { return nil })
				}
			}))
			defer nodeServer.Close()
			node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(nodeServer.URL, "http"), &websocket.DialOptions{Subprotocols: []string{desktoprelay.ControlProtocol}})
			if e != nil {
				t.Fatal(e)
			}
			defer node.CloseNow()
			workerDone := make(chan struct{})
			go func() {
				defer close(workerDone)
				for {
					var q desktoprelay.Request
					if desktoprelay.ReadJSON(ctx, node, &q) != nil {
						return
					}
					_, hash, e := q.Binding()
					if e != nil {
						return
					}
					r := desktoprelay.Response{ID: q.ID, RequestSHA256: hash, OK: true}
					if q.Discovery != nil {
						r.Discovery = &guestdesktop.DiscoveryResult{Version: 1, Discovery: *q.Discovery, RequestSHA256: hash, Epochs: guestdesktop.Epochs{GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32), DesktopEpoch: strings.Repeat("b", 32)}}
					}
					if q.Open != nil {
						entry, e := broker.Consume("node-a", desktoprelay.DataHello{Nonce: q.Nonce, AttachmentID: q.Open.Identity.AttachmentID, RequestSHA256: hash})
						if e != nil {
							return
						}
						a, b := net.Pipe()
						entry.Ready <- a
						go desktopTestServer(b, input)
					}
					if desktoprelay.WriteJSON(ctx, node, r) != nil {
						return
					}
				}
			}()
			defer func() { cancel(); node.CloseNow(); <-workerDone }()
			token := f.token
			beforeTicket := mode == "view_removed_before_ticket"
			membership := mode == "view_membership" || beforeTicket
			demotion := mode == "control_demotion"
			var revoke func()
			if membership {
				mode = "view"
				token, revoke = gatewayMember(t, f, f.project, "viewer")
			} else if demotion {
				mode = "control"
				token, _ = gatewayMember(t, f, f.project, "operator")
				principal, err := f.service.Authenticate(f.ctx, token)
				if err != nil {
					t.Fatal(err)
				}
				revoke = func() {
					if _, err := f.service.Provision(f.ctx, f.token, authzHex(t), "member.set", auth.ProvisionSpec{ProjectID: f.project, UserID: principal.User.ID, Role: "viewer"}, ""); err != nil {
						t.Fatal(err)
					}
				}
			}
			base := "/v1/projects/" + f.project + "/machines/" + machine + "/desktops"
			var created struct {
				Desktop machines.DesktopSession `json:"desktop"`
			}
			terminalPOST(t, f, base, token, `{"key":"desktop","mode":"`+mode+`"}`, 202, &created)
			session := created.Desktop
			d := session.Discovery
			if session.Phase != "pending_discovery" || session.RevokedAt != nil || d.Validate() != nil ||
				d.SessionID != session.ID || d.ProjectID != f.project || d.MachineID != machine ||
				string(d.Mode) != mode || d.Policy != guestdesktop.FixedPolicy() {
				t.Fatal("unexpected desktop admission")
			}
			path := base + "/" + created.Desktop.ID
			if membership && !beforeTicket {
				checkForeignGateway(t, f, path, "{}", "/attach", desktoprelay.BrowserProtocol, "desktop_denied")
			}
			get, _ := http.NewRequest(http.MethodGet, f.server.URL+path, nil)
			get.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: token})
			response, err := http.DefaultClient.Do(get)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			if response.StatusCode != 200 {
				t.Fatal("same-origin GET without Origin", response.StatusCode)
			}

			var expired machines.DesktopAttachment
			if expiryMode {
				expired = waitDesktopLeaseExpiry(t, ctx, f, machine, session.ID, path)
			}
			var ticket struct {
				Ticket string `json:"ticket"`
			}
			terminalPOST(t, f, path+"/tickets", token, `{}`, 201, &ticket)
			if beforeTicket {
				checkRemovalBeforeTicket(t, f, path, token, ticket.Ticket, desktoprelay.BrowserProtocol, "{}", revoke)
				var untouched bool
				if err := f.db.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(consumed_at IS NULL AND attachment_id IS NULL)
 FROM desktop_tickets WHERE desktop_id=$1`, session.ID).Scan(&untouched); err != nil || !untouched {
					t.Fatal("expected the original desktop ticket to remain unconsumed", err)
				}
				var attached bool
				if err := f.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM desktop_attachments WHERE desktop_id=$1)`, session.ID).Scan(&attached); err != nil || attached {
					t.Fatal("expected no desktop attachment", err)
				}
				return
			}
			headers := http.Header{"Origin": []string{f.server.URL}, "Cookie": []string{"shapebox-dev=" + token}}
			browser, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(f.server.URL, "http")+path+"/attach", &websocket.DialOptions{HTTPHeader: headers, Subprotocols: []string{desktoprelay.BrowserProtocol}})
			if e != nil {
				t.Fatal(e)
			}
			defer browser.CloseNow()
			if e = desktoprelay.WriteJSON(ctx, browser, map[string]string{"ticket": ticket.Ticket}); e != nil {
				t.Fatal(e)
			}
			stream := desktoprelay.Stream(ctx, browser)
			desktopTestBrowser(t, stream)
			if expiryMode {
				var fresh bool
				err := f.db.QueryRowContext(ctx, `SELECT count(*)=1 AND bool_and(id<>$2 AND created_at>=$3)
					FROM desktop_attachments WHERE desktop_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp()`,
					session.ID, expired.Identity.AttachmentID, expired.ExpiresAt).Scan(&fresh)
				if err != nil || !fresh {
					t.Fatal("expected exactly one fresh attachment after expiry", err)
				}
				requireUnchangedDesktopLease(t, ctx, f, expired)
				return
			}
			if busyMode {
				checkDesktopBusyRetry(t, ctx, f, base, session.ID, browser)
				return
			}
			if revoke != nil {
				checkIdleRevocation(t, f, browser, revoke, path, token, "{}")
				if demotion {
					// Same session still has view permission on this machine.
					var view struct {
						Desktop machines.DesktopSession `json:"desktop"`
					}
					terminalPOST(t, f, base, token, `{"key":"after-demotion","mode":"view"}`, 202, &view)
					terminalPOST(t, f, base+"/"+view.Desktop.ID+"/tickets", token, "{}", 201, nil)
					terminalPOST(t, f, base, token, `{"key":"control-again","mode":"control"}`, 403, nil)
				}
				return
			}
			key := []byte{4, 1, 0, 0, 0, 0, 0, 65}
			stream.Write(key)
			if mode == "control" {
				select {
				case got := <-input:
					if string(got) != string(key) {
						t.Fatal(got)
					}
				case <-time.After(time.Second):
					t.Fatal("control input not forwarded")
				}
				if deleteMode {
					for _, tc := range []struct {
						path, origin, csrf, media string
						want                      int
					}{
						{path, f.server.URL, "", "application/json", 403},
						{path, "https://foreign.example", auth.CSRF(f.token), "application/json", 403},
						{path, f.server.URL, auth.CSRF(f.token), "text/plain", 415},
						{"/v1/session", f.server.URL, auth.CSRF(f.token), "application/json", 405},
						{path + "/tickets", f.server.URL, auth.CSRF(f.token), "application/json", 405},
						{path, f.server.URL, auth.CSRF(f.token), "application/json", 200},
					} {
						req, _ := http.NewRequest(http.MethodDelete, f.server.URL+tc.path, nil)
						req.Header.Set("Origin", tc.origin)
						req.Header.Set("X-CSRF-Token", tc.csrf)
						req.Header.Set("Content-Type", tc.media)
						req.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: f.token})
						resp, err := http.DefaultClient.Do(req)
						if err != nil {
							t.Fatal(err)
						}
						if tc.want == http.StatusOK {
							var closed machines.DesktopSession
							err := json.NewDecoder(resp.Body).Decode(&closed)
							resp.Body.Close()
							if err != nil || closed.ID != session.ID || closed.Discovery != d || closed.Phase != "revoked" || closed.RevokedAt == nil {
								t.Fatalf("unexpected desktop revocation response (decode error %v)", err)
							}
						} else {
							io.Copy(io.Discard, resp.Body)
							resp.Body.Close()
						}
						if resp.StatusCode != tc.want {
							t.Fatalf("DELETE %s got %d want %d", tc.path, resp.StatusCode, tc.want)
						}
					}
				} else {
					principal, e := f.service.Authenticate(f.ctx, f.token)
					if e != nil {
						t.Fatal(e)
					}
					if _, e = f.db.ExecContext(f.ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, principal.SessionID); e != nil {
						t.Fatal(e)
					}
				}
			}
			stream.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, e = stream.Read(make([]byte, 1)); e == nil {
				t.Fatal("unauthorized stream remained open")
			}
			if timeout, ok := e.(net.Error); ok && timeout.Timeout() {
				t.Fatal("revocation did not close before read deadline", e)
			}
			// The browser learns why: a viewer's refused input ends the relay,
			// a revoked auth session is unauthorized, a deleted session revoked.
			want := closeRelayEnded
			if mode == "control" {
				want = closeUnauthorized
				if deleteMode {
					want = closeRevoked
				}
			}
			var closed websocket.CloseError
			if !errors.As(e, &closed) || closed.Code != want.Code || closed.Reason != want.Reason {
				t.Fatalf("close %v, want %d %q", e, want.Code, want.Reason)
			}
			if mode == "view" {
				select {
				case <-input:
					t.Fatal("viewer input reached guest")
				default:
				}
			}
			var consumed int
			if e = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM desktop_tickets WHERE desktop_id=$1 AND consumed_at IS NOT NULL`, created.Desktop.ID).Scan(&consumed); e != nil || consumed != 1 {
				t.Fatal("ticket consumption", consumed, e)
			}
		})
	}
}

func TestDesktopDataUnpairedHandshakesHaveIndependentBound(t *testing.T) {
	f, _, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f.handler.desktopBroker = desktoprelay.New(ctx)
	f.handler.desktopContext = ctx
	f.handler.desktopDataSlots = make(chan struct{}, 16)
	f.handler.secure = true
	var der []byte
	if e := f.db.QueryRowContext(f.ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	// Inject verified transport metadata for this handler-bound regression only;
	// this does not count as actual TLS client-certificate qualification.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		f.handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	f.handler.host = strings.TrimPrefix(server.URL, "http://")
	var sockets []*websocket.Conn
	defer func() {
		for _, c := range sockets {
			c.CloseNow()
		}
	}()
	dial := func() (*websocket.Conn, *http.Response, error) {
		return websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/v1/nodes/desktop-data", &websocket.DialOptions{Subprotocols: []string{desktoprelay.DataProtocol}})
	}
	for i := 0; i < 16; i++ {
		c, _, e := dial()
		if e != nil {
			t.Fatal("bounded slot admission", i, e)
		}
		sockets = append(sockets, c)
	}
	c, response, e := dial()
	if c != nil {
		c.CloseNow()
	}
	if e == nil || response == nil || response.StatusCode != 429 {
		t.Fatal("unbounded authenticated handshake", e, response)
	}
	sockets[0].CloseNow()
	deadline := time.Now().Add(time.Second)
	for len(f.handler.desktopDataSlots) != 15 {
		if time.Now().After(deadline) {
			t.Fatal("handshake slot not released")
		}
		time.Sleep(time.Millisecond)
	}
	c, _, e = dial()
	if e != nil {
		t.Fatal("released slot not reusable", e)
	}
	sockets = append(sockets, c)
	if e = desktoprelay.WriteJSON(ctx, c, desktoprelay.DataHello{Nonce: strings.Repeat("a", 64), AttachmentID: strings.Repeat("b", 32), RequestSHA256: strings.Repeat("c", 64)}); e != nil {
		t.Fatal(e)
	}
	deadline = time.Now().Add(time.Second)
	for len(f.handler.desktopDataSlots) != 15 {
		if time.Now().After(deadline) {
			t.Fatal("rejected nonce retained slot")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDesktopControlAdmissionBoundBeforeIdentityDatabaseWait(t *testing.T) {
	f, _, _ := terminalRunningFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	f.handler.desktopBroker = desktoprelay.New(ctx)
	f.handler.desktopContext = ctx
	f.handler.desktopControlSlots = make(chan struct{}, 64)
	f.handler.secure = true
	var der []byte
	if e := f.db.QueryRowContext(f.ctx, `SELECT certificate_pem FROM node_certificates WHERE node_id='node-a' AND status='active'`).Scan(&der); e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		f.handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	f.handler.host = strings.TrimPrefix(server.URL, "http://")
	lock, e := f.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Rollback()
	if _, e = lock.ExecContext(ctx, `SELECT id FROM nodes WHERE id='node-a' FOR UPDATE`); e != nil {
		t.Fatal(e)
	}
	request := func() (int, error) {
		r, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/v1/nodes/desktop-relay", nil)
		r.Header.Set("Sec-WebSocket-Protocol", desktoprelay.ControlProtocol)
		response, e := http.DefaultClient.Do(r)
		if e != nil {
			return 0, e
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		return response.StatusCode, nil
	}
	done := make(chan error, 64)
	for i := 0; i < 64; i++ {
		go func() { _, e := request(); done <- e }()
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(f.handler.desktopControlSlots) != 64 {
		if time.Now().After(deadline) {
			t.Fatal("control requests not held before DB", len(f.handler.desktopControlSlots))
		}
		time.Sleep(time.Millisecond)
	}
	status, e := request()
	if e != nil || status != 429 {
		t.Fatal("control admission unbounded", status, e)
	}
	if e = lock.Rollback(); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 64; i++ {
		select {
		case e := <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-ctx.Done():
			t.Fatal("control requests leaked")
		}
	}
	if len(f.handler.desktopControlSlots) != 0 {
		t.Fatal("control slots leaked")
	}
}

func desktopRetry(t *testing.T, ctx context.Context, f *eventFixture, path, token string) *websocket.Conn {
	t.Helper()
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	terminalPOST(t, f, path+"/tickets", token, "{}", 201, &ticket)
	headers := http.Header{"Origin": []string{f.server.URL}, "Cookie": []string{"shapebox-dev=" + token}}
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(f.server.URL, "http")+path+"/attach", &websocket.DialOptions{HTTPHeader: headers, Subprotocols: []string{desktoprelay.BrowserProtocol}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	if err := desktoprelay.WriteJSON(ctx, c, ticket); err != nil {
		t.Fatal(err)
	}
	return c
}

// A second browser sees a typed refusal while the operator still owns the
// stream. The dashboard asks for a fresh ticket after the owner disconnects.
func checkDesktopBusyRetry(t *testing.T, ctx context.Context, f *eventFixture, base, owner string, control *websocket.Conn) {
	t.Helper()
	token, _ := gatewayMember(t, f, f.project, "viewer")
	var created struct {
		Desktop machines.DesktopSession `json:"desktop"`
	}
	terminalPOST(t, f, base, token, `{"key":"busy-viewer","mode":"view"}`, 202, &created)
	id := created.Desktop.ID
	path := base + "/" + id
	checkTickets := func(wantUsed int) {
		t.Helper()
		var used, unused int
		if err := f.db.QueryRowContext(ctx, `SELECT count(consumed_at),count(*) FILTER(WHERE consumed_at IS NULL AND expires_at>clock_timestamp()) FROM desktop_tickets WHERE desktop_id=$1`, id).Scan(&used, &unused); err != nil || used != wantUsed || unused != 1 {
			t.Fatal("unexpected ticket accounting", used, unused, err)
		}
	}
	release := func(c *websocket.Conn, session string) {
		t.Helper()
		c.CloseNow()
		deadline := time.Now().Add(5 * time.Second)
		for {
			var released bool
			if err := f.db.QueryRowContext(ctx, `SELECT count(*)=1 AND count(revoked_at)=1 FROM desktop_attachments WHERE desktop_id=$1`, session).Scan(&released); err != nil {
				t.Fatal(err)
			}
			if released {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("attachment not released after browser exit")
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	if got := readClose(t, desktopRetry(t, ctx, f, path, token)); got.Code != 4409 || got.Reason != "attachment_busy" {
		t.Fatal("expected attachment_busy", got.Code)
	}
	checkTickets(0)
	release(control, owner)
	viewer := desktopRetry(t, ctx, f, path, token)
	desktopTestBrowser(t, desktoprelay.Stream(ctx, viewer))
	checkTickets(1)
	release(viewer, id)
}

// B1 expiry is separate from the gateway's normal disconnect/release path.
// Consume the first ticket in the store to model an abandoned lease with no
// gateway left to renew or release it. Both later attempts use the gateway.
func waitDesktopLeaseExpiry(t *testing.T, ctx context.Context, f *eventFixture, machine, id, path string) machines.DesktopAttachment {
	t.Helper()
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	terminalPOST(t, f, path+"/tickets", f.token, "{}", 201, &ticket)
	p, err := f.service.Authenticate(ctx, f.token)
	if err != nil {
		t.Fatal(err)
	}
	first, err := f.handler.machines.ConsumeDesktopTicketFor(ctx, p, f.project, machine, id, ticket.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	c := desktopRetry(t, ctx, f, path, f.token)
	if got := readClose(t, c); got.Code != 4409 || got.Reason != "attachment_busy" {
		t.Fatal("missing busy refusal", got.Code)
	}
	now := requireUnchangedDesktopLease(t, ctx, f, first)
	if !now.Before(first.ExpiresAt) {
		t.Fatal("refusal not observed before lease deadline")
	}
	t.Logf("4409 received with %v left on original lease", first.ExpiresAt.Sub(now))
	for now.Before(first.ExpiresAt) {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(first.ExpiresAt.Sub(now)):
		}
		now = requireUnchangedDesktopLease(t, ctx, f, first)
	}
	return first
}

func requireUnchangedDesktopLease(t *testing.T, ctx context.Context, f *eventFixture, a machines.DesktopAttachment) time.Time {
	t.Helper()
	var now time.Time
	err := f.db.QueryRowContext(ctx, `SELECT clock_timestamp() FROM desktop_attachments
		WHERE id=$1 AND desktop_id=$2 AND revoked_at IS NULL AND created_at=leased_at
		AND expires_at=created_at+interval '30 seconds' AND expires_at=$3`,
		a.Identity.AttachmentID, a.Identity.SessionID, a.ExpiresAt).Scan(&now)
	if err != nil {
		t.Fatal("original lease missing, released or altered", err)
	}
	return now
}
