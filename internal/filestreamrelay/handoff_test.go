package filestreamrelay

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/noderelay"
)

// A replaced control connection keeps answering the request it carries (the
// in-flight prepare in the M3 rerun-3 failure), new requests reach the
// replacement, and a dropped connection fails its waiters at once with the
// typed reconnecting error instead of holding them to the request deadline.
func TestFileStreamRelayReplacementDrainsAndDropFailsFast(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b := New(ctx)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{ControlProtocol}})
		if e == nil {
			b.ServeNode(r.Context(), "node-a", &x509.Certificate{}, c, func(context.Context) error { return nil })
		}
	}))
	defer srv.Close()
	dial := func() *websocket.Conn {
		t.Helper()
		b.mu.Lock()
		previous := b.peers["node-a"]
		b.mu.Unlock()
		c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), &websocket.DialOptions{Subprotocols: []string{ControlProtocol}})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.CloseNow() })
		for end := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
			b.mu.Lock()
			p := b.peers["node-a"]
			b.mu.Unlock()
			if p != nil && p != previous {
				return c
			}
			if time.Now().After(end) {
				t.Fatal("peer not registered")
			}
		}
	}
	answer := func(c *websocket.Conn) {
		t.Helper()
		var q Request
		if e := ReadJSON(ctx, c, &q); e != nil {
			t.Fatal(e)
		}
		_, hash, _ := q.Binding()
		if e := WriteJSON(ctx, c, Response{ID: q.ID, RequestSHA256: hash, OK: true}); e != nil {
			t.Fatal(e)
		}
	}
	old := dial()
	done := make(chan error, 2)
	call := func(id string) { _, _, e := b.Call(ctx, "node-a", Request{Close: id}); done <- e }
	go call(strings.Repeat("a", 32))
	var held Request
	if e := ReadJSON(ctx, old, &held); e != nil {
		t.Fatal(e)
	}
	successor := dial()
	if live, draining := b.Live("node-a"); !live || draining != 1 {
		t.Fatal("replaced connection not draining", live, draining)
	}
	go call(strings.Repeat("b", 32))
	answer(successor)
	if e := <-done; e != nil {
		t.Fatal("new request on replacement", e)
	}
	_, hash, _ := held.Binding()
	if e := WriteJSON(ctx, old, Response{ID: held.ID, RequestSHA256: hash, OK: true}); e != nil {
		t.Fatal(e)
	}
	if e := <-done; e != nil {
		t.Fatal("in-flight request lost on replacement", e)
	}
	go call(strings.Repeat("c", 32))
	if e := ReadJSON(ctx, successor, &held); e != nil {
		t.Fatal(e)
	}
	start := time.Now()
	successor.CloseNow()
	if e := <-done; !errors.Is(e, noderelay.ErrReconnecting) || time.Since(start) > 2*time.Second {
		t.Fatal("waiter on dropped connection", e, time.Since(start))
	}
	// Only the draining connection remains; it receives no new requests, and
	// until the node redials callers get the typed reconnecting answer.
	if _, _, e := b.Call(ctx, "node-a", Request{Close: strings.Repeat("d", 32)}); !errors.Is(e, noderelay.ErrReconnecting) {
		t.Fatal("request between drop and redial", e)
	}
	next := dial()
	go call(strings.Repeat("e", 32))
	answer(next)
	if e := <-done; e != nil {
		t.Fatal("reconnected relay did not serve", e)
	}
}
