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
	"github.com/shapehost/shapebox/internal/noderelaytest"
)

// A caller that gives up only abandons its own call. Its request frame is
// written under the connection's context, never the caller's (coder/websocket
// closes a connection whose write context ends before the write returns), its
// pending entry is released once, and the node's late answer is validated and
// dropped. The node connection that every other request shares survives; the
// listener pauses the broker's write after the frame reached the node.
func TestCallerCancelKeepsSharedConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b := New(ctx)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{ControlProtocol}})
		if e == nil {
			b.ServeNode(r.Context(), "node-a", &x509.Certificate{}, c, func(context.Context) error { return nil })
		}
	}))
	pause := noderelaytest.Wrap(srv.Listener)
	srv.Listener = pause
	srv.Start()
	t.Cleanup(func() { pause.Resume(); srv.Close() })
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), &websocket.DialOptions{Subprotocols: []string{ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { node.CloseNow() })
	var p *peer
	for end := time.Now().Add(2 * time.Second); p == nil; time.Sleep(time.Millisecond) {
		b.mu.Lock()
		p = b.peers["node-a"]
		b.mu.Unlock()
		if p == nil && time.Now().After(end) {
			t.Fatal("peer not registered")
		}
	}
	id := func(i int) string { return strings.Repeat(string("0123456789abcdef"[i]), 32) }
	read := func() Request {
		t.Helper()
		var q Request
		if e := ReadJSON(ctx, node, &q); e != nil {
			t.Fatal("shared connection closed by a canceled caller", e)
		}
		return q
	}
	answer := func(q Request, hash string) error {
		if hash == "" {
			_, hash, _ = q.Binding()
		}
		return WriteJSON(ctx, node, Response{ID: q.ID, RequestSHA256: hash, OK: true})
	}
	alive := func(sequence uint64) {
		t.Helper()
		done := make(chan error, 1)
		go func() { _, _, e := b.Call(ctx, "node-a", Request{Close: id(9)}); done <- e }()
		q := read()
		if q.Sequence != sequence {
			t.Fatal("sequence", q.Sequence, sequence)
		}
		if e := answer(q, ""); e != nil {
			t.Fatal(e)
		}
		if e := <-done; e != nil {
			t.Fatal("request after a canceled caller", e)
		}
		select {
		case <-p.done:
			t.Fatal("connection ended")
		default:
		}
		b.mu.Lock()
		same := b.peers["node-a"] == p
		b.mu.Unlock()
		if !same {
			t.Fatal("connection replaced")
		}
	}

	// The caller cancels after its frame reached the node but before the
	// broker's write returned.
	pause.Pause()
	callCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 4)
	go func() { _, _, e := b.Call(callCtx, "node-a", Request{Close: id(0)}); done <- e }()
	select {
	case <-pause.Sent:
	case <-ctx.Done():
		t.Fatal("request not written")
	}
	stop()
	pause.Resume()
	if e = <-done; !errors.Is(e, ErrUnavailable) {
		t.Fatal("canceled call", e)
	}
	if e = answer(read(), ""); e != nil {
		t.Fatal("late answer to the canceled call", e)
	}
	alive(2)

	// Canceled waiters release the pending limit without touching the
	// connection, and their late answers are dropped.
	callCtx, stop = context.WithCancel(ctx)
	for i := 0; i < 4; i++ {
		go func() { _, _, e := b.Call(callCtx, "node-a", Request{Close: id(i)}); done <- e }()
	}
	held := make([]Request, 4)
	for i := range held {
		held[i] = read()
	}
	if _, _, e = b.Call(ctx, "node-a", Request{Close: id(5)}); !errors.Is(e, ErrUnavailable) {
		t.Fatal("pending limit", e)
	}
	stop()
	for range held {
		if e = <-done; !errors.Is(e, ErrUnavailable) {
			t.Fatal("canceled call", e)
		}
	}
	p.mu.Lock()
	left := len(p.pending)
	p.mu.Unlock()
	if left != 0 {
		t.Fatal("pending entries kept", left)
	}
	for _, q := range held {
		if e = answer(q, ""); e != nil {
			t.Fatal(e)
		}
	}
	alive(7)

	// A canceled caller sends nothing and consumes no sequence.
	if _, _, e = b.Call(callCtx, "node-a", Request{Close: id(6)}); !errors.Is(e, ErrUnavailable) {
		t.Fatal("canceled call dispatched", e)
	}
	alive(8)

	// A late answer is still validated: one that does not match its abandoned
	// request ends the connection.
	callCtx, stop = context.WithCancel(ctx)
	go func() { _, _, e := b.Call(callCtx, "node-a", Request{Close: id(7)}); done <- e }()
	late := read()
	stop()
	if e = <-done; !errors.Is(e, ErrUnavailable) {
		t.Fatal("canceled call", e)
	}
	if e = answer(late, strings.Repeat("0", 64)); e != nil {
		t.Fatal(e)
	}
	select {
	case <-p.done:
	case <-ctx.Done():
		t.Fatal("mismatched late answer accepted")
	}
}
