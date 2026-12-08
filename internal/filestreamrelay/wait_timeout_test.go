package filestreamrelay

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/noderelay"
)

func setBounds(t *testing.T, call, answer time.Duration) {
	t.Helper()
	oldCall, oldAnswer := callBound, answerBound
	callBound, answerBound = call, answer
	t.Cleanup(func() { callBound, answerBound = oldCall, oldAnswer })
}

func entries(p *peer) (pending, retired int, head uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.pending), len(p.retired), p.head
}

// A caller still waiting when callBound passes fails only its own call, typed
// and retryable (noderelay.ErrAnswerTimeout), on a slow but answering node:
// its request was queued on the node behind an earlier slow one. The shared
// connection stays up, another stream of the node keeps being served on it,
// both late answers are validated and dropped, every entry is released once and
// sequences stay consecutive.
func TestWaitingCallerTimeoutKeepsSlowNodeConnection(t *testing.T) {
	setBounds(t, 300*time.Millisecond, 5*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	b, node, p := reviewNode(t, ctx)
	// Another stream of the node, opened earlier on this connection.
	stream := strings.Repeat("5", 32)
	b.mu.Lock()
	b.owners["node-a/"+stream] = p
	b.mu.Unlock()
	// The node is busy with an earlier request whose caller gave up.
	slow, _ := abandonWritten(t, ctx, b, node)
	// A caller queued behind it still waits when its own bound passes.
	start := time.Now()
	waited := make(chan error, 1)
	go func() {
		_, _, e := b.Call(ctx, "node-a", Request{Close: strings.Repeat("6", 32)})
		waited <- e
	}()
	var queued Request
	if e := ReadJSON(ctx, node, &queued); e != nil {
		t.Fatal(e)
	}
	if e := <-waited; !errors.Is(e, noderelay.ErrAnswerTimeout) {
		t.Fatal("waiting caller past its bound", e)
	}
	if elapsed := time.Since(start); elapsed < callBound {
		t.Fatal("call failed before its bound", elapsed)
	}
	alive(t, p, "a waiting caller's own deadline ended the shared connection")
	if live, _ := b.Live("node-a"); !live {
		t.Fatal("connection no longer current")
	}
	if pending, retired, _ := entries(p); pending != 0 || retired != 2 {
		t.Fatal("timed-out call not retired exactly once", pending, retired)
	}
	// The slow node answers both, late.
	answer(t, ctx, node, slow)
	answer(t, ctx, node, queued)
	for {
		if _, retired, _ := entries(p); retired == 0 {
			break
		}
		select {
		case <-p.done:
			t.Fatal("late answer ended the connection")
		case <-ctx.Done():
			t.Fatal("late answers not read")
		case <-time.After(time.Millisecond):
		}
	}
	// The other stream is still routed to and served on this connection.
	done := make(chan error, 1)
	go func() {
		_, _, e := b.Call(ctx, "node-a", Request{Close: stream})
		done <- e
	}()
	var next Request
	if e := ReadJSON(ctx, node, &next); e != nil {
		t.Fatal("connection ended", e)
	}
	if queued.Sequence != slow.Sequence+1 || next.Sequence != queued.Sequence+1 {
		t.Fatal("sequences", slow.Sequence, queued.Sequence, next.Sequence)
	}
	answer(t, ctx, node, next)
	if e := <-done; e != nil {
		t.Fatal("other stream's request", e)
	}
	if pending, retired, head := entries(p); pending != 0 || retired != 0 || head != 0 {
		t.Fatal("entries left", pending, retired, head)
	}
	alive(t, p, "connection ended")
}

// A node that reads requests but never answers is still reconnected when its
// caller waits past callBound: the caller fails at callBound without ending the
// connection, and the liveness rule ends it answerBound after the request
// became the oldest.
func TestWaitingCallerTimeoutLeavesSilentNodeToLiveness(t *testing.T) {
	setBounds(t, 200*time.Millisecond, 1500*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, node, p := reviewNode(t, ctx)
	done := make(chan error, 1)
	go func() {
		_, _, e := b.Call(ctx, "node-a", Request{Close: strings.Repeat("a", 32)})
		done <- e
	}()
	var q Request
	if e := ReadJSON(ctx, node, &q); e != nil {
		t.Fatal(e)
	}
	read := time.Now()
	if e := <-done; !errors.Is(e, noderelay.ErrAnswerTimeout) {
		t.Fatal("silent node", e)
	}
	alive(t, p, "the caller's bound ended the connection")
	if pending, retired, head := entries(p); pending != 0 || retired != 1 || head != q.Sequence {
		t.Fatal("timed-out call not retired as the oldest", pending, retired, head)
	}
	select {
	case <-p.done:
	case <-ctx.Done():
		t.Fatal("silent connection kept after the liveness bound")
	}
	if elapsed := time.Since(read); elapsed < answerBound*3/4 {
		t.Fatal("connection ended before the liveness bound", elapsed)
	}
	if live, _ := b.Live("node-a"); live {
		t.Fatal("silent connection still current")
	}
	if _, _, e := b.Call(ctx, "node-a", Request{Close: strings.Repeat("b", 32)}); !errors.Is(e, noderelay.ErrReconnecting) {
		t.Fatal("call after the silent connection ended", e)
	}
}
