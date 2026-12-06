package previewgateway

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestpreview"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/previewrelay"
	"github.com/coder/websocket"
)

// brw82Want is every security header the gateway sends and its only value.
// It is spelled out here, not read from securityHeaders, so a changed value
// fails the test.
var brw82Want = map[string]string{
	"Strict-Transport-Security":  "max-age=31536000",
	"Cache-Control":              "no-store",
	"Referrer-Policy":            "no-referrer",
	"X-Content-Type-Options":     "nosniff",
	"Cross-Origin-Opener-Policy": "same-origin",
}

// brw82Guest is a guest value for each name that would widen or remove the
// gateway's.
var brw82Guest = map[string]string{
	"Strict-Transport-Security":  "max-age=63072000; includeSubDomains; preload",
	"Cache-Control":              "public, max-age=86400",
	"Referrer-Policy":            "unsafe-url",
	"X-Content-Type-Options":     "sniff",
	"Cross-Origin-Opener-Policy": "unsafe-none",
}

func brw82SetGuest(h http.Header) {
	for k, v := range brw82Guest {
		h.Set(k, v)
	}
	// A second guest COOP value, so "replace" and "add" differ.
	h.Add("Cross-Origin-Opener-Policy", "unsafe-none")
}

// brw82Once reports any security header that is missing, repeated or not
// the gateway's value.
func brw82Once(h http.Header) string {
	for k, want := range brw82Want {
		if got := h.Values(k); len(got) != 1 || got[0] != want {
			return fmt.Sprintf("%s = %q, want exactly [%q]", k, got, want)
		}
	}
	return ""
}

// proxiedGateway is the real gateway, broker-backed as in testBrokerTransport,
// in front of guest. It returns a client and the gateway's URL.
func proxiedGateway(t *testing.T, ctx context.Context, guest http.Handler) (*http.Client, string, string) {
	t.Helper()
	upstream := httptest.NewServer(guest)
	t.Cleanup(upstream.Close)
	broker := previewrelay.New(ctx)
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
		if e != nil {
			return
		}
		broker.ServeNode(ctx, "node-a", &x509.Certificate{}, c, func(context.Context) error { return nil })
	}))
	t.Cleanup(control.Close)
	node, _, e := websocket.Dial(ctx, control.URL, &websocket.DialOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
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
				c, e := net.Dial("tcp", strings.TrimPrefix(upstream.URL, "http://"))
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
	t.Cleanup(func() { node.CloseNow(); <-nodeDone })
	if e = node.Ping(ctx); e != nil {
		t.Fatal(e)
	}
	g, f, host := testGateway(t)
	g.ctx = ctx
	g.broker = broker
	f.a = machines.PreviewAttachment{Identity: guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("a", 32)}, RouteID: strings.Repeat("b", 32), AttachmentID: strings.Repeat("c", 32)}, ExpiresAt: time.Now().UTC().Add(60 * time.Second)}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = host
		r.TLS.ServerName = host
		g.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 20 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client, server.URL, host
}

// brw82Handler is a guest that sets weak values for every security header on
// every answer it gives: a plain answer, a 103 before the final answer, an
// answer the gateway refuses, a broken answer, an answer whose trailers carry
// the names, and a WebSocket upgrade.
func brw82Handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		switch r.URL.Path {
		case "/":
			io.WriteString(w, "guest-marker")
			return
		case "/weak":
			brw82SetGuest(h)
			io.WriteString(w, "guest-marker")
		case "/early":
			brw82SetGuest(h)
			h.Set("Link", "</a.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			io.WriteString(w, "guest-marker")
		case "/refused":
			brw82SetGuest(h)
			h.Set("Set-Cookie", "app=x; Domain=preview.test")
			io.WriteString(w, "guest-marker")
		case "/broken":
			brw82SetGuest(h)
			c, _, e := http.NewResponseController(w).Hijack()
			if e == nil {
				c.Close()
			}
		case "/trailer":
			brw82SetGuest(h)
			h.Set("Trailer", "Cross-Origin-Opener-Policy, X-Guest-Trailer")
			w.WriteHeader(200)
			io.WriteString(w, "guest-marker")
			http.NewResponseController(w).Flush()
			h.Set("Cross-Origin-Opener-Policy", "unsafe-none")
			h.Set("X-Guest-Trailer", "kept")
			// Undeclared trailers too.
			for k, v := range brw82Guest {
				h.Set(http.TrailerPrefix+k, v)
			}
		case "/raw":
			// Names in any case, on the wire as the guest writes them, and a
			// trailer set that differs from the announced one, so the proxy
			// forwards them as undeclared trailers.
			c, rw, e := http.NewResponseController(w).Hijack()
			if e != nil {
				return
			}
			defer c.Close()
			rw.WriteString("HTTP/1.1 200 OK\r\nstrict-transport-security: max-age=0\r\nCACHE-CONTROL: public, max-age=86400\r\n" +
				"referrer-policy: unsafe-url\r\nx-CONTENT-type-OPTIONS: sniff\r\ncross-origin-opener-policy: unsafe-none\r\n" +
				"Cross-Origin-Opener-Policy: unsafe-none\r\nTransfer-Encoding: chunked\r\nTrailer: x-declared, referrer-policy\r\n\r\n" +
				"c\r\nguest-marker\r\n0\r\nx-declared: d\r\nx-undeclared: u\r\nreferrer-policy: unsafe-url\r\n" +
				"strict-transport-security: max-age=0\r\nCROSS-ORIGIN-OPENER-POLICY: unsafe-none\r\ncache-control: public\r\n\r\n")
			rw.Flush()
		case "/ws":
			brw82SetGuest(h)
			c, e := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if e != nil {
				return
			}
			defer c.CloseNow()
			kind, data, e := c.Read(r.Context())
			if e == nil {
				c.Write(r.Context(), kind, data)
			}
		default:
			http.NotFound(w, r)
		}
	})
}

// BRW-82: every answer of the real gateway carries each security header
// exactly once, with the gateway's value, whatever the guest sends: on a
// proxied answer (GET and HEAD, names in any case), after a dropped 103, on
// a refused or broken answer (the ErrorHandler), in announced and
// unannounced trailers, on a WebSocket upgrade and on a refusal before any
// proxying.
func TestBRW82SecurityHeadersOncePerAnswer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client, url, host := proxiedGateway(t, ctx, brw82Handler(t))
	for _, c := range []struct {
		method string
		path   string
		status int
		cookie bool
		body   string
	}{
		{"GET", "/", 200, true, "guest-marker"},
		{"GET", "/weak", 200, true, "guest-marker"},
		{"HEAD", "/weak", 200, true, ""},
		{"GET", "/early", 200, true, "guest-marker"},
		{"GET", "/refused", 502, true, ""},
		{"GET", "/broken", 502, true, ""},
		{"GET", "/trailer", 200, true, "guest-marker"},
		{"GET", "/raw", 200, true, "guest-marker"},
		{"GET", "/weak", 401, false, ""}, // refused before any proxying
	} {
		informational := 0
		trace := &httptrace.ClientTrace{Got1xxResponse: func(int, textproto.MIMEHeader) error { informational++; return nil }}
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), c.method, url+c.path, nil)
		if c.cookie {
			req.AddCookie(&http.Cookie{Name: CookieName, Value: "private"})
		}
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(c.path, e)
		}
		body, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		if e != nil {
			t.Fatal(c.path, e)
		}
		if resp.StatusCode != c.status || (c.body != "" && string(body) != c.body) || informational != 0 {
			t.Fatal(c.path, resp.StatusCode, string(body), informational)
		}
		if problem := brw82Once(resp.Header); problem != "" {
			t.Errorf("%s (%d): %s", c.path, c.status, problem)
		}
		for k := range brw82Want {
			if v := resp.Trailer.Values(k); len(v) != 0 {
				t.Errorf("%s: guest trailer %s = %q reached the browser", c.path, k, v)
			}
		}
		// The scrub drops only the security names: other guest trailers pass,
		// so the trailer case really carried trailers through the gateway.
		if c.path == "/trailer" && resp.Trailer.Get("X-Guest-Trailer") != "kept" {
			t.Errorf("/trailer: guest trailers did not reach the client: %v", resp.Trailer)
		}
		if c.path == "/raw" && (resp.Trailer.Get("X-Declared") != "d" || resp.Trailer.Get("X-Undeclared") != "u") {
			t.Errorf("/raw: guest trailers did not reach the client: %v", resp.Trailer)
		}
	}
	conn, resp, e := websocket.Dial(ctx, url+"/ws", &websocket.DialOptions{HTTPClient: client, HTTPHeader: http.Header{"Origin": {"https://" + host}, "Cookie": {CookieName + "=private"}}})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.CloseNow()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatal(resp.StatusCode)
	}
	if problem := brw82Once(resp.Header); problem != "" {
		t.Errorf("/ws (101): %s", problem)
	}
	if e = conn.Write(ctx, websocket.MessageText, []byte("echo")); e != nil {
		t.Fatal(e)
	}
	if kind, data, e := conn.Read(ctx); e != nil || kind != websocket.MessageText || string(data) != "echo" {
		t.Fatal("websocket mismatch", e)
	}
}

// The guest fixture really sends the weak values, so the test above is not
// passing on an answer that never carried them.
func TestBRW82GuestSendsWeakValues(t *testing.T) {
	guest := httptest.NewServer(brw82Handler(t))
	defer guest.Close()
	for _, path := range []string{"/weak", "/early", "/trailer", "/raw"} {
		resp, e := http.Get(guest.URL + path)
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if brw82Once(resp.Header) == "" {
			t.Fatal(path, "guest answer already has the gateway's values")
		}
		if path == "/trailer" && resp.Trailer.Get("Strict-Transport-Security") != brw82Guest["Strict-Transport-Security"] {
			t.Fatal("guest trailers missing", resp.Trailer)
		}
		if path == "/raw" && (resp.Trailer.Get("Strict-Transport-Security") != "max-age=0" || len(resp.Header.Values("Cross-Origin-Opener-Policy")) != 2) {
			t.Fatal("raw guest answer lacks its weak values", resp.Header, resp.Trailer)
		}
	}
}
