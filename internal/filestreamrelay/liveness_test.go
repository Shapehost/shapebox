package filestreamrelay

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// abandonWritten starts a call, waits until the node has read its request,
// gives the call up and returns the request and when the node read it.
func abandonWritten(t *testing.T, ctx context.Context, b *Broker, node *websocket.Conn) (Request, time.Time) {
	t.Helper()
	callCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() {
		_, _, e := b.Call(callCtx, "node-a", Request{Close: strings.Repeat("a", 32)})
		done <- e
	}()
	var q Request
	if e := ReadJSON(ctx, node, &q); e != nil {
		t.Fatal(e)
	}
	read := time.Now()
	stop()
	if e := <-done; !errors.Is(e, ErrUnavailable) {
		t.Fatal("abandoned call", e)
	}
	return q, read
}

// A node that reads requests but never answers is reconnected even when every
// caller gives up before the broker's bound: the abandoned call ends the
// connection answerBound after it was written, not when its caller gave up.
func TestAbandonedUnansweredCallEndsConnectionAtBound(t *testing.T) {
	old := answerBound
	answerBound = 400 * time.Millisecond
	t.Cleanup(func() { answerBound = old })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, node, p := reviewNode(t, ctx)
	_, read := abandonWritten(t, ctx, b, node)
	select {
	case <-p.done:
		t.Fatal("a caller giving up ended the shared connection")
	default:
	}
	select {
	case <-p.done:
	case <-ctx.Done():
		t.Fatal("silent node kept after its abandoned call passed the bound")
	}
	if elapsed := time.Since(read); elapsed < answerBound/2 {
		t.Fatal("connection ended before the bound", elapsed)
	}
	if live, _ := b.Live("node-a"); live {
		t.Fatal("silent connection still current")
	}
}

// An abandoned call answered before its bound leaves the connection serving:
// the bound applies only to calls still unanswered.
func TestAnsweredAbandonedCallKeepsConnectionPastBound(t *testing.T) {
	old := answerBound
	answerBound = 300 * time.Millisecond
	t.Cleanup(func() { answerBound = old })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, node, p := reviewNode(t, ctx)
	q, _ := abandonWritten(t, ctx, b, node)
	_, hash, _ := q.Binding()
	if e := WriteJSON(ctx, node, Response{ID: q.ID, RequestSHA256: hash, OK: true}); e != nil {
		t.Fatal(e)
	}
	for {
		p.mu.Lock()
		n := len(p.retired)
		p.mu.Unlock()
		if n == 0 {
			break
		}
		select {
		case <-p.done:
			t.Fatal("valid late answer ended the connection")
		case <-ctx.Done():
			t.Fatal("late answer not read")
		case <-time.After(time.Millisecond):
		}
	}
	// A bound timer that fires as the answer arrives finds the call
	// answered and leaves the connection alone.
	p.expire(q.Sequence)
	select {
	case <-p.done:
		t.Fatal("answered abandoned call ended the connection at its bound")
	case <-time.After(3 * answerBound):
	}
	done := make(chan error, 1)
	go func() {
		_, _, e := b.Call(ctx, "node-a", Request{Close: strings.Repeat("b", 32)})
		done <- e
	}()
	var next Request
	if e := ReadJSON(ctx, node, &next); e != nil {
		t.Fatal("connection ended", e)
	}
	_, hash, _ = next.Binding()
	if e := WriteJSON(ctx, node, Response{ID: next.ID, RequestSHA256: hash, OK: true}); e != nil {
		t.Fatal(e)
	}
	if e := <-done; e != nil {
		t.Fatal("call after an answered abandoned call", e)
	}
}
