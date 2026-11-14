//go:build integration

package httpapi

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/desktoprelay"
	"github.com/ccycv/agents-cloud/internal/guestdesktop"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/coder/websocket"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
	f.handler.desktopSlots = make(chan struct{}, 8)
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
		r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: tc.cookie})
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
	for _, mode := range []string{"view", "control"} {
		t.Run(mode, func(t *testing.T) {
			f, machine, _ := terminalRunningFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			broker := desktoprelay.New(ctx)
			f.handler.desktopBroker = broker
			f.handler.desktopContext = ctx
			f.handler.desktopSlots = make(chan struct{}, 8)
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
			base := "/v1/projects/" + f.project + "/machines/" + machine + "/desktops"
			var created struct {
				Desktop machines.DesktopSession `json:"desktop"`
			}
			terminalPOST(t, f, base, f.token, `{"key":"desktop","mode":"`+mode+`"}`, 202, &created)
			path := base + "/" + created.Desktop.ID
			get, _ := http.NewRequest(http.MethodGet, f.server.URL+path, nil)
			get.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
			response, err := http.DefaultClient.Do(get)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			if response.StatusCode != 200 {
				t.Fatal("same-origin GET without Origin", response.StatusCode)
			}

			var ticket struct {
				Ticket string `json:"ticket"`
			}
			terminalPOST(t, f, path+"/tickets", f.token, `{}`, 201, &ticket)
			headers := http.Header{"Origin": []string{f.server.URL}, "Cookie": []string{"agents-cloud-dev=" + f.token}}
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
				principal, e := f.service.Authenticate(f.ctx, f.token)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = f.db.ExecContext(f.ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, principal.SessionID); e != nil {
					t.Fatal(e)
				}
			}
			stream.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, e = stream.Read(make([]byte, 1)); e == nil {
				t.Fatal("unauthorized stream remained open")
			}
			if timeout, ok := e.(net.Error); ok && timeout.Timeout() {
				t.Fatal("revocation did not close before read deadline", e)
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
