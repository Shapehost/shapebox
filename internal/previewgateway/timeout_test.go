package previewgateway

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previewrelay"
)

// A preview open the node's live relay does not answer within the broker's
// per-call bound (8 s) answers the typed retryable 503 node_relay_timeout with
// Retry-After, not the untyped 409, and the node's relay connection stays up:
// the next request on it is still read by the node.
func TestOpenAnswerTimeoutIsTypedAndKeepsConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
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
	// The node reads every request and answers none: it is busy.
	read := make(chan previewrelay.Request, 4)
	go func() {
		for {
			var q previewrelay.Request
			if previewrelay.ReadJSON(ctx, node, &q) != nil {
				close(read)
				return
			}
			read <- q
		}
	}()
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
	defer server.Close()
	get := func() *http.Response {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, "GET", server.URL+"/", nil)
		req.AddCookie(&http.Cookie{Name: CookieName, Value: "private"})
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, e := server.Client().Do(req)
		if e != nil {
			t.Fatal(e)
		}
		return resp
	}
	resp := get()
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "2" || string(body) != `{"error":"node_relay_timeout"}`+"\n" {
		t.Fatal("open timeout", resp.StatusCode, resp.Header.Get("Retry-After"), string(body))
	}
	if q, ok := <-read; !ok || q.Open == nil || q.Sequence != 1 {
		t.Fatal("open not sent", q)
	}
	// The connection outlived the timed-out open: a new request reaches the
	// node on it, with the next sequence.
	next := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, "GET", server.URL+"/", nil)
		req.AddCookie(&http.Cookie{Name: CookieName, Value: "private"})
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, e := server.Client().Do(req)
		if e != nil {
			resp = nil
		}
		next <- resp
	}()
	select {
	case q, ok := <-read:
		if !ok || q.Open == nil || q.Sequence != 2 {
			t.Fatal("connection ended after the open timeout", ok, q.Sequence)
		}
	case <-ctx.Done():
		t.Fatal("second open never reached the node")
	}
	cancel()
	if r := <-next; r != nil {
		r.Body.Close()
	}
}
