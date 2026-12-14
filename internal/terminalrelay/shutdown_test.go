package terminalrelay

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/noderelay"
)

// Replacing a connection inside one broker can drain it. Stopping that
// broker instead loses both connections. A fresh broker has no route until
// the node dials it, even when the previous broker still has a live route.
func TestSingleGatewayBrokerShutdownAndFreshRegistration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const node = "node-a"
	call := func(b *Broker, q Request) <-chan error {
		done := make(chan error, 1)
		go func() { _, err := b.Call(ctx, node, q); done <- err }()
		return done
	}
	identity := fixturePTYIdentity(t)
	input := func(sequence uint64) Request {
		return signedPTYRequest(t, guestpty.Request{
			Version: 1, Op: "input", Identity: identity,
			WriterLease: strings.Repeat("a", 32), Sequence: sequence, Data: []byte("x"),
		})
	}
	b, dial := fairBroker(t)
	first := dial()
	draining := currentPeer(t, b)
	sent := call(b, input(1))
	written, err := ReadRequest(ctx, first)
	if err != nil || written.PTY == nil || written.PTY.Op != "input" || written.PTY.Sequence != 1 || string(written.PTY.Data) != "x" {
		t.Fatal("input did not reach the first connection", err)
	}

	second := dial()
	current := currentPeer(t, b)
	discovery := call(b, fixtureRequest(t))
	request, err := ReadRequest(ctx, second)
	if err != nil || request.Discovery == nil {
		t.Fatal("missing discovery on replacement", err)
	}
	// Default share is one call per project. The next input cannot be sent.
	queued := call(b, input(2))
	waitQueued(t, ctx, b, current, 1)
	if live, n := b.Live(node); !live || n != 1 {
		t.Fatal("expected current and draining connections", live, n)
	}

	fresh, redial := fairBroker(t)
	noRoute := func(b *Broker) {
		t.Helper()
		if live, n := b.Live(node); live || n != 0 {
			t.Fatal("unexpected route", live, n)
		}
		for _, q := range []Request{fixtureRequest(t), input(3)} {
			if _, err := b.Call(ctx, node, q); !errors.Is(err, ErrUnavailable) {
				t.Fatal("unregistered broker accepted or misclassified a call", err)
			}
		}
	}
	noRoute(fresh)
	b.Close()
	for _, tc := range []struct {
		name string
		done <-chan error
		want error
	}{
		{"sent input", sent, ErrUnknown},
		{"current discovery", discovery, noderelay.ErrReconnecting},
		{"queued input", queued, ErrUnavailable},
	} {
		select {
		case err := <-tc.done:
			if !errors.Is(err, tc.want) {
				t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
			}
		case <-ctx.Done():
			t.Fatalf("%s remained blocked after shutdown", tc.name)
		}
	}
	// A second data frame would mean there was more work at the node
	// than the broker reported. Both sockets must end without one.
	if _, _, err := first.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatal("draining connection did not close cleanly", err)
	}
	if _, _, err := second.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatal("current connection did not close cleanly", err)
	}
	idle(t, ctx, b, draining)
	idle(t, ctx, b, current)
	noRoute(b)
	noRoute(fresh)

	// This explicit discovery must be the first message on the fresh route.
	conn := redial()
	q := projectRequest(t, strings.Repeat("5", 32))
	recovered := call(fresh, q)
	got, err := ReadRequest(ctx, conn)
	if err != nil || got.Sequence != 1 || got.Discovery == nil || *got.Discovery != *q.Discovery {
		t.Fatal("first message after redial was not the new discovery", err)
	}
	if err = WriteResponse(ctx, conn, response(got)); err != nil {
		t.Fatal(err)
	}
	if err = <-recovered; err != nil {
		t.Fatal("fresh discovery failed", err)
	}
	idle(t, ctx, fresh, currentPeer(t, fresh))
	noRoute(b)
}
