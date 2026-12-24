//go:build integration

package httpapi

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/previewrelay"
)

// The enrolled node's control loop pairs one real gateway stream with a
// loopback HTTP server through the data WebSocket. The node and guest are fixtures.
type customerGuest struct {
	client            *http.Client
	ctx               context.Context
	nodeURL, nodeHost string
	joined            chan struct{}
	disconnected      chan struct{}
	addr              string
	attachment        string // owned by the node control loop
	closed            atomic.Bool
	requests          atomic.Int32
	served            atomic.Bool
}

func newCustomerGuest(t *testing.T, ctx context.Context, client *http.Client, nodeURL, nodeHost string, routeHost func() string, streaming bool) *customerGuest {
	t.Helper()
	g := &customerGuest{client: client, ctx: ctx, nodeURL: nodeURL, nodeHost: nodeHost, joined: make(chan struct{})}
	path := "/"
	if streaming {
		path = "/stream"
		g.disconnected = make(chan struct{})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.requests.Add(1) != 1 || r.Method != http.MethodGet || r.RequestURI != path || r.Host != routeHost()+":8443" ||
			r.Header.Get("X-Forwarded-Proto") != "https" || len(r.Header.Values("Cookie")) != 0 ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Referer")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if streaming {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if _, err := io.WriteString(w, "ready\n"); err != nil {
				return
			}
			g.served.Store(true)
			if err := http.NewResponseController(w).Flush(); err != nil {
				g.served.Store(false)
				return
			}
			// Only a peer disconnect counts. Fixture cancellation must not
			// substitute for the gateway closing the stream.
			select {
			case <-r.Context().Done():
				if g.ctx.Err() == nil {
					close(g.disconnected)
				}
			case <-g.ctx.Done():
			}
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if _, err := io.WriteString(w, `<!doctype html><title>Preview fixture</title><link rel="icon" href="data:,">`); err == nil {
			g.served.Store(true)
		}
	}))
	t.Cleanup(server.Close)
	g.addr = server.Listener.Addr().String()
	return g
}

func (g *customerGuest) handle(q previewrelay.Request, hash string, result guestpreview.DiscoveryResult) bool {
	node, digest, err := q.Binding()
	if err != nil || digest != hash {
		return false
	}
	if q.Close != "" {
		if q.Close != g.attachment || !g.served.Load() {
			return false
		}
		select {
		case <-g.joined:
			return g.closed.CompareAndSwap(false, true)
		case <-g.ctx.Done():
			return false
		case <-time.After(4 * time.Second):
			return false
		}
	}
	if q.Open == nil || g.attachment != "" || node != "node-a" || !q.Open.Request().ValidAt(time.Now()) {
		return false
	}
	d := result.Discovery
	id := q.Open.Identity
	if !result.ValidFor(d) || d.Port != 8080 || id.Runtime != d.Runtime || id.Target != d.Target || id.RouteID != d.RouteID || id.Epochs != result.Epochs {
		return false
	}
	// The guest address is fixed by the fixture and never supplied by a request.
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(g.ctx, "tcp", g.addr)
	if err != nil {
		return false
	}
	pair, cancel := context.WithTimeout(g.ctx, 5*time.Second)
	defer cancel()
	data, _, err := websocket.Dial(pair, g.nodeURL+"/v1/nodes/preview-data", &websocket.DialOptions{HTTPClient: g.client, Host: g.nodeHost, Subprotocols: []string{previewrelay.DataProtocol}})
	if err != nil {
		conn.Close()
		return false
	}
	hello := previewrelay.DataHello{Nonce: q.Nonce, AttachmentID: id.AttachmentID, RequestSHA256: hash}
	var ack previewrelay.DataAck
	if data.Subprotocol() != previewrelay.DataProtocol || previewrelay.WriteJSON(pair, data, hello) != nil || previewrelay.ReadJSON(pair, data, &ack) != nil || !ack.ValidFor(hello) {
		data.CloseNow()
		conn.Close()
		return false
	}
	go func() {
		defer close(g.joined)
		defer data.CloseNow()
		previewrelay.Copy(g.ctx, conn, previewrelay.Stream(g.ctx, data))
	}()
	g.attachment = id.AttachmentID
	return true
}

func (g *customerGuest) verify(t *testing.T) {
	t.Helper()
	if g.disconnected != nil {
		select {
		case <-g.disconnected:
		case <-g.ctx.Done():
			t.Fatal("fixture canceled before guest stream disconnected")
		case <-time.After(5 * time.Second):
			t.Fatal("guest stream did not disconnect")
		}
	}
	if !g.closed.Load() {
		t.Fatal("customer guest copy did not finish with a matching close")
	}
	if !g.served.Load() || g.requests.Load() != 1 {
		t.Fatal("expected exactly one sanitized guest request")
	}
}
