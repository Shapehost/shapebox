package previewgateway

import (
	"context"
	"crypto/x509"
	"fmt"
	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type revokeStage int

const (
	keepAuthorized revokeStage = iota
	revokeDuringOpen
	revokeAfterEcho
)

func TestBrokerBackedHTTPAndWebSocket(t *testing.T) {
	testBrokerTransport(t, keepAuthorized)
}

func TestRevocationDuringOpenPreventsGuestHTTPBytes(t *testing.T) {
	testBrokerTransport(t, revokeDuringOpen)
}

func TestRevocationDropsPendingWebSocketFrame(t *testing.T) {
	testBrokerTransport(t, revokeAfterEcho)
}

// Revoke after the next guest bytes have reached the gateway's buffer.
// Checking only before a blocking read would allow that batch through.
type revokeOnGuestRead struct {
	net.Conn
	armed   <-chan struct{}
	revoked *atomic.Bool
}

func (c *revokeOnGuestRead) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		select {
		case <-c.armed:
			c.revoked.Store(true)
		default:
		}
	}
	return n, err
}

func testBrokerTransport(t *testing.T, stage revokeStage) {
	var revoked, denied, closeMatched atomic.Bool
	sendNext := make(chan struct{})
	var guestRequests atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		guestRequests.Add(1)
		if r.URL.Path == "/ws" {
			c, e := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if e != nil {
				return
			}
			defer c.CloseNow()
			kind, data, e := c.Read(r.Context())
			if e == nil {
				if c.Write(ctx, kind, data) == nil {
					if stage == revokeAfterEcho {
						select {
						case <-sendNext:
						case <-ctx.Done():
							return
						}
						if err := c.Write(ctx, kind, []byte("pending")); err != nil {
							return
						}
					}
					// Keep the guest open until the client ends the stream.
					_, _, _ = c.Read(ctx)
				}
			}
			return
		}
		if r.Header.Get("Authorization") != "" || strings.Contains(r.Header.Get("Cookie"), CookieName) || r.Header.Get("X-Forwarded-Host") != "" {
			http.Error(w, "credential leak", 500)
			return
		}
		if r.URL.Path == "/early" {
			// A guest 103 Early Hints carrying headers sanitizeResponse
			// would refuse or strip on a final answer.
			w.Header().Set("Set-Cookie", "app=x; Domain=preview.test")
			w.Header().Set("Clear-Site-Data", `"*"`)
			w.Header().Set("Link", "</a.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			for _, k := range []string{"Set-Cookie", "Clear-Site-Data", "Link"} {
				w.Header().Del(k)
			}
			io.WriteString(w, "guest-marker")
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
		var attachment string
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
				attachment = q.Open.Identity.AttachmentID
				switch stage {
				case revokeDuringOpen:
					revoked.Store(true)
				case revokeAfterEcho:
					c = &revokeOnGuestRead{Conn: c, armed: sendNext, revoked: &revoked}
				}
				if d.Deliver(c) != nil {
					return
				}
			} else if q.Close != "" && q.Close == attachment {
				closeMatched.Store(true)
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
	f.check = func() error {
		if revoked.Load() {
			denied.Store(true)
			return errUnavailable
		}
		return nil
	}
	g.ctx = ctx
	g.broker = broker
	f.a = machines.PreviewAttachment{Identity: guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("a", 32)}, RouteID: strings.Repeat("b", 32), AttachmentID: strings.Repeat("c", 32)}, ExpiresAt: time.Now().UTC().Add(30 * time.Second)}
	finished := make(chan string, 4)
	waitReleased := func(path string) {
		t.Helper()
		// Reading the final HTTP byte can precede the broker close
		// acknowledgement and deferred slot release in ServeHTTP.
		select {
		case got := <-finished:
			if got != path {
				t.Fatalf("finished %q, want %q", got, path)
			}
		case <-ctx.Done():
			t.Fatalf("waiting for %s cleanup: %v", path, ctx.Err())
		}
		if slots, users, projects := g.slots.InUse(); slots != 0 || users != 0 || projects != 0 {
			t.Fatal("finished handler retained capacity", path, slots, users, projects)
		}
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = host
		r.TLS.ServerName = host
		g.ServeHTTP(w, r)
		finished <- r.URL.Path
	}))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	paths := []string{"/", "/redirect", "/early"}
	switch stage {
	case revokeDuringOpen:
		paths = []string{"/"}
	case revokeAfterEcho:
		paths = nil
	}
	for _, path := range paths {
		var informational []string
		trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
			informational = append(informational, fmt.Sprint(code, h))
			return nil
		}}
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", server.URL+path, nil)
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
		waitReleased(path)
		if e != nil {
			t.Fatal(e)
		}
		if stage == revokeDuringOpen {
			if resp.StatusCode != 409 || guestRequests.Load() != 0 {
				t.Fatal("revoked open forwarded HTTP", resp.StatusCode, guestRequests.Load())
			}
			return
		}
		if path == "/" && (resp.StatusCode != 200 || string(body) != "guest-marker") {
			t.Fatal(resp.StatusCode, string(body))
		}
		// The gateway forwards no informational answer: ReverseProxy would
		// copy its headers before ModifyResponse runs.
		if len(informational) != 0 {
			t.Fatal("forwarded a guest 1xx", path, informational)
		}
		if path == "/early" && (resp.StatusCode != 200 || string(body) != "guest-marker" || resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Clear-Site-Data") != "" || resp.Header.Get("Link") != "" || resp.Header.Get("Strict-Transport-Security") != hsts) {
			t.Fatal("early hints leaked into the final answer", resp.StatusCode, string(body), resp.Header)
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
	// The handed-off stream keeps its slot until finish: an open WebSocket is
	// one stream in the pool (the attach must not release it on return).
	if slots, users, projects := g.slots.InUse(); slots != 1 || users != 1 || projects != 1 {
		t.Fatal("open stream holds no slot", slots, users, projects)
	}
	if stage == revokeAfterEcho {
		close(sendNext)
		if _, _, err := conn.Reader(ctx); err == nil {
			t.Fatal("gateway forwarded a pending WebSocket frame after revocation")
		}
		if ctx.Err() != nil || !revoked.Load() || !denied.Load() {
			t.Fatal("stream ended without a refused check on pending guest data", ctx.Err())
		}
		waitReleased("/ws")
		f.mu.Lock()
		defer f.mu.Unlock()
		if !closeMatched.Load() || f.released != 1 || f.discarded != 0 {
			t.Fatal("expected one acknowledged attachment release", closeMatched.Load(), f.released, f.discarded)
		}
		return
	}
	conn.CloseNow()
	waitReleased("/ws")
}
func TestAggregateBudgetAndCloseJoin(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := &boundedConn{Conn: a, remaining: 3, check: func() bool { return true }}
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
