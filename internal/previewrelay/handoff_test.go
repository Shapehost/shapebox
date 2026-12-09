package previewrelay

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

func TestPreviewRelayReplacementDrainsAndDropFailsFast(t *testing.T) {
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
	old := dial()
	done := make(chan error, 1)
	go func() { _, _, e := b.Call(ctx, "node-a", Request{Close: strings.Repeat("a", 32)}); done <- e }()
	var held Request
	if e := ReadJSON(ctx, old, &held); e != nil {
		t.Fatal(e)
	}
	dial()
	if live, draining := b.Live("node-a"); !live || draining != 1 {
		t.Fatal("replaced connection not draining", live, draining)
	}
	_, hash, _ := held.Binding()
	if e := WriteJSON(ctx, old, Response{ID: held.ID, RequestSHA256: hash, OK: true}); e != nil {
		t.Fatal(e)
	}
	if e := <-done; e != nil {
		t.Fatal("in-flight request lost on replacement", e)
	}
	b.mu.Lock()
	b.owners["node-a/"+strings.Repeat("b", 32)] = b.draining["node-a"][0]
	b.mu.Unlock()
	go func() { _, _, e := b.Call(ctx, "node-a", Request{Close: strings.Repeat("b", 32)}); done <- e }()
	if e := ReadJSON(ctx, old, &held); e != nil {
		t.Fatal("owned request not routed to its connection", e)
	}
	start := time.Now()
	old.CloseNow()
	if e := <-done; !errors.Is(e, noderelay.ErrReconnecting) || time.Since(start) > 2*time.Second {
		t.Fatal("waiter on dropped connection", e, time.Since(start))
	}
}
