package desktoprelay

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestdesktop"
	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/coder/websocket"
)

type handoffNode struct {
	conn     *websocket.Conn
	requests chan Request
}

func handoffFixture(t *testing.T) (*Broker, func() handoffNode) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	b := New(ctx)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{ControlProtocol}})
		if e != nil {
			return
		}
		b.ServeNode(r.Context(), "node-a", &x509.Certificate{}, c, func(context.Context) error { return nil })
	}))
	t.Cleanup(func() { cancel(); srv.Close() })
	return b, func() handoffNode {
		t.Helper()
		b.mu.Lock()
		previous := b.peers["node-a"]
		b.mu.Unlock()
		c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), &websocket.DialOptions{Subprotocols: []string{ControlProtocol}})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.CloseNow() })
		n := handoffNode{c, make(chan Request, 8)}
		go func() {
			for {
				var q Request
				if ReadJSON(ctx, c, &q) != nil {
					close(n.requests)
					return
				}
				n.requests <- q
			}
		}()
		end := time.Now().Add(2 * time.Second)
		for {
			b.mu.Lock()
			p := b.peers["node-a"]
			b.mu.Unlock()
			if p != nil && p != previous {
				return n
			}
			if time.Now().After(end) {
				t.Fatal("peer not registered")
			}
			time.Sleep(time.Millisecond)
		}
	}
}
func (n handoffNode) next(t *testing.T) Request {
	t.Helper()
	select {
	case q, ok := <-n.requests:
		if !ok {
			t.Fatal("node connection closed")
		}
		return q
	case <-time.After(3 * time.Second):
		t.Fatal("request did not reach this connection")
	}
	return Request{}
}
func (n handoffNode) reply(t *testing.T, q Request) {
	t.Helper()
	_, hash, e := q.Binding()
	if e != nil {
		t.Fatal(e)
	}
	r := Response{ID: q.ID, OK: true, RequestSHA256: hash}
	if q.Discovery != nil {
		r.Discovery = &guestdesktop.DiscoveryResult{Version: 1, Discovery: *q.Discovery, RequestSHA256: hash, Epochs: testEpochs()}
	}
	if e = WriteJSON(context.Background(), n.conn, r); e != nil {
		t.Fatal(e)
	}
}
func testEpochs() guestdesktop.Epochs {
	return guestdesktop.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("a", 32), DesktopEpoch: strings.Repeat("b", 32)}
}
func testIdentity(attachment string) guestdesktop.Identity {
	d := testDiscovery()
	return guestdesktop.Identity{Runtime: d.Runtime, Policy: d.Policy, Epochs: testEpochs(), SessionID: d.SessionID, AttachmentID: attachment, Mode: d.Mode}
}

// An active desktop stream survives a make-before-break relay replacement:
// renewals for it stay on the connection that opened it, while new requests go
// to the replacement. When the old connection drops, its waiters fail at once
// with the typed reconnecting error.
func TestDesktopStreamSurvivesRelayReplacementAndDropFailsFast(t *testing.T) {
	b, dial := handoffFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	attachment := strings.Repeat("c", 32)
	identity := testIdentity(attachment)
	expires := time.Now().UTC().Add(time.Minute)
	old := dial()
	done := make(chan error, 1)
	go func() {
		_, _, e := b.Call(ctx, "node-a", Request{Open: &guestdesktop.Open{Version: guestdesktop.Version, Identity: identity, ExpiresAt: expires}, Nonce: strings.Repeat("d", 64)})
		done <- e
	}()
	old.reply(t, old.next(t))
	if e := <-done; e != nil {
		t.Fatal("open", e)
	}
	successor := dial()
	if live, draining := b.Live("node-a"); !live || draining != 1 {
		t.Fatal("replaced connection not draining", live, draining)
	}
	d := testDiscovery()
	go func() { _, _, e := b.Call(ctx, "node-a", Request{Discovery: &d}); done <- e }()
	successor.reply(t, successor.next(t))
	if e := <-done; e != nil {
		t.Fatal("new request on replacement", e)
	}
	renew := guestdesktop.Renew{Version: guestdesktop.Version, Identity: identity, ExpiresAt: expires}
	go func() { _, _, e := b.Call(ctx, "node-a", Request{Renew: &renew}); done <- e }()
	old.reply(t, old.next(t))
	if e := <-done; e != nil {
		t.Fatal("renewal did not reach the stream's connection", e)
	}
	go func() { _, _, e := b.Call(ctx, "node-a", Request{Renew: &renew}); done <- e }()
	old.next(t)
	start := time.Now()
	old.conn.CloseNow()
	if e := <-done; !errors.Is(e, noderelay.ErrReconnecting) || time.Since(start) > 2*time.Second {
		t.Fatal("waiter on dropped connection", e, time.Since(start))
	}
	go func() { _, _, e := b.Call(ctx, "node-a", Request{Renew: &renew}); done <- e }()
	successor.reply(t, successor.next(t))
	if e := <-done; e != nil {
		t.Fatal("ownership not released with its connection", e)
	}
	if live, draining := b.Live("node-a"); !live || draining != 0 {
		t.Fatal("dropped connection still listed", live, draining)
	}
}
