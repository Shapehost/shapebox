package previewgateway

import (
	"context"
	"crypto/x509"
	"github.com/ccycv/agents-cloud/internal/guestpreview"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/previewrelay"
	"github.com/coder/websocket"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBrokerBackedHTTPAndWebSocket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			c, e := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if e != nil {
				return
			}
			defer c.CloseNow()
			kind, data, e := c.Read(r.Context())
			if e == nil {
				c.Write(r.Context(), kind, data)
			}
			return
		}
		if r.Header.Get("Authorization") != "" || strings.Contains(r.Header.Get("Cookie"), CookieName) || r.Header.Get("X-Forwarded-Host") != "" {
			http.Error(w, "credential leak", 500)
			return
		}
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "https://unrelated.invalid/")
			w.WriteHeader(302)
			return
		}
		io.WriteString(w, "guest-marker")
	}))
	defer guest.Close()
	broker := previewrelay.New(ctx)
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
		if e != nil {
			return
		}
		broker.ServeNode(ctx, "node-a", &x509.Certificate{}, c, func(context.Context) error { return nil })
	}))
	defer control.Close()
	node, _, e := websocket.Dial(ctx, control.URL, &websocket.DialOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	nodeDone := make(chan struct{})
	go func() {
		defer close(nodeDone)
		for {
			var q previewrelay.Request
			if previewrelay.ReadJSON(ctx, node, &q) != nil {
				return
			}
			_, hash, e := q.Binding()
			if e != nil {
				return
			}
			if q.Open != nil {
				d, e := broker.Consume("node-a", previewrelay.DataHello{Nonce: q.Nonce, AttachmentID: q.Open.Identity.AttachmentID, RequestSHA256: hash})
				if e != nil {
					return
				}
				c, e := net.Dial("tcp", strings.TrimPrefix(guest.URL, "http://"))
				if e != nil {
					return
				}
				if d.Deliver(c) != nil {
					return
				}
			}
			if previewrelay.WriteJSON(ctx, node, previewrelay.Response{ID: q.ID, RequestSHA256: hash, OK: true}) != nil {
				return
			}
		}
	}()
	if e = node.Ping(ctx); e != nil {
		t.Fatal(e)
	} // reader registration precedes the pong
	defer func() { cancel(); node.CloseNow(); <-nodeDone }()
	g, f, host := testGateway(t)
	g.ctx = ctx
	g.broker = broker
	f.a = machines.PreviewAttachment{Identity: guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("a", 32)}, RouteID: strings.Repeat("b", 32), AttachmentID: strings.Repeat("c", 32)}, ExpiresAt: time.Now().UTC().Add(30 * time.Second)}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = host
		r.TLS.ServerName = host
		g.ServeHTTP(w, r)
	}))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, path := range []string{"/", "/redirect"} {
		req, _ := http.NewRequestWithContext(ctx, "GET", server.URL+path, nil)
		req.AddCookie(&http.Cookie{Name: CookieName, Value: "private"})
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Authorization", "dashboard-secret")
		req.Header.Set("X-Forwarded-Host", "evil")
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		if e != nil {
			t.Fatal(e)
		}
		if path == "/" && (resp.StatusCode != 200 || string(body) != "guest-marker") {
			t.Fatal(resp.StatusCode, string(body))
		}
		if path == "/redirect" && (resp.StatusCode != 302 || resp.Header.Get("Location") != "https://unrelated.invalid/") {
			t.Fatal("redirect followed")
		}
	}
	conn, _, e := websocket.Dial(ctx, server.URL+"/ws", &websocket.DialOptions{HTTPClient: client, HTTPHeader: http.Header{"Origin": {"https://" + host}, "Cookie": {CookieName + "=private"}}})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.CloseNow()
	if e = conn.Write(ctx, websocket.MessageText, []byte("echo")); e != nil {
		t.Fatal(e)
	}
	kind, body, e := conn.Read(ctx)
	if e != nil || kind != websocket.MessageText || string(body) != "echo" {
		t.Fatal("websocket mismatch", e)
	}
}
func TestAggregateBudgetAndCloseJoin(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := &boundedConn{Conn: a, remaining: 3}
	written := make(chan error, 1)
	go func() { _, e := b.Write([]byte("ab")); written <- e }()
	var raw [2]byte
	if _, e := io.ReadFull(c, raw[:]); e != nil {
		t.Fatal(e)
	}
	if e := <-written; e != nil {
		t.Fatal(e)
	}
	if _, e := c.Write([]byte("cd")); e == nil {
		t.Fatal("bidirectional budget bypass")
	}
	c.Close()
	if _, e := c.Read(raw[:]); e == nil {
		t.Fatal("IO after joined close")
	}
}
