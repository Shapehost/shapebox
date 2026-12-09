package desktoprelay

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestdesktop"
	"github.com/shapehost/shapebox/internal/noderelay"
)

// A node may type only a refused open, and only as project capacity: Call
// then returns ErrCapacity (which is still ErrUnavailable). Any other use of
// the field is a protocol violation that ends the connection.
func TestOpenRefusalTypedOnlyForRefusedOpens(t *testing.T) {
	b, dial := handoffFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	open := func(n int) Request {
		return Request{Open: &guestdesktop.Open{Version: guestdesktop.Version, Identity: testIdentity(strings.Repeat(string(rune('a'+n)), 32)), ExpiresAt: time.Now().UTC().Add(time.Minute)}, Nonce: strings.Repeat("d", 64)}
	}
	d := testDiscovery()
	answer := func(node handoffNode, ok bool, refusal string) {
		t.Helper()
		q := node.next(t)
		_, hash, e := q.Binding()
		if e != nil {
			t.Fatal(e)
		}
		r := Response{ID: q.ID, RequestSHA256: hash, OK: ok, Refusal: refusal}
		if ok && q.Discovery != nil {
			r.Discovery = &guestdesktop.DiscoveryResult{Version: 1, Discovery: *q.Discovery, RequestSHA256: hash, Epochs: testEpochs()}
		}
		if e = WriteJSON(ctx, node.conn, r); e != nil {
			t.Fatal(e)
		}
	}
	node := dial()
	for _, tc := range []struct {
		refusal  string
		capacity bool
	}{{noderelay.RefusalCapacity, true}, {"", false}} {
		done := make(chan error, 1)
		go func() { _, _, e := b.Call(ctx, "node-a", open(1)); done <- e }()
		answer(node, false, tc.refusal)
		e := <-done
		if !errors.Is(e, ErrUnavailable) || errors.Is(e, ErrCapacity) != tc.capacity {
			t.Fatalf("refusal %q: %v", tc.refusal, e)
		}
	}
	for _, tc := range []struct {
		name    string
		q       Request
		ok      bool
		refusal string
	}{
		{"accepted open", open(2), true, noderelay.RefusalCapacity},
		{"unknown refusal", open(3), false, "busy"},
		{"refused discovery", Request{Discovery: &d}, false, noderelay.RefusalCapacity},
		{"refused close", Request{Close: strings.Repeat("e", 32)}, false, noderelay.RefusalCapacity},
	} {
		done := make(chan error, 1)
		go func() { _, _, e := b.Call(ctx, "node-a", tc.q); done <- e }()
		answer(node, tc.ok, tc.refusal)
		if e := <-done; !errors.Is(e, noderelay.ErrReconnecting) {
			t.Fatalf("%s: violation answered %v", tc.name, e)
		}
		select {
		case _, open := <-node.requests:
			if open {
				t.Fatal(tc.name, "unexpected request")
			}
		case <-time.After(3 * time.Second):
			t.Fatal(tc.name, "connection kept after a protocol violation")
		}
		node = dial()
	}
}
