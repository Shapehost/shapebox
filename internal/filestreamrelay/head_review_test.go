package filestreamrelay

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// A live node answers each request within its own limits once it starts it,
// so the liveness bound must exceed them: a cancelled caller must not end the
// connection of a node whose helper is slow but still within those limits.
func TestAnswerBoundExceedsNodeLimits(t *testing.T) {
	if answerBound <= NodeCallBound+NodeWriteBound {
		t.Fatal("answerBound", answerBound, "does not exceed the node's limits", NodeCallBound+NodeWriteBound)
	}
}

func answer(t *testing.T, ctx context.Context, node *websocket.Conn, q Request) {
	t.Helper()
	_, hash, _ := q.Binding()
	if e := WriteJSON(ctx, node, Response{ID: q.ID, RequestSHA256: hash, OK: true}); e != nil {
		t.Fatal(e)
	}
}

func alive(t *testing.T, p *peer, why string) {
	t.Helper()
	select {
	case <-p.done:
		t.Fatal(why)
	default:
	}
}

// A request waiting on the node behind an earlier unanswered one is timed
// from when it became the oldest, not from its write: the node starts it only
// when a slot frees. Each answer here comes within the bound of the request
// becoming the oldest, but the second comes after the bound from its write.
func TestQueuedCallTimedFromOldest(t *testing.T) {
	old := answerBound
	answerBound = time.Second
	t.Cleanup(func() { answerBound = old })
	step := answerBound * 7 / 10
	for _, first := range []string{"abandoned", "waiting"} {
		t.Run(first, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			b, node, p := reviewNode(t, ctx)
			var a Request
			waited := make(chan error, 1)
			if first == "abandoned" {
				a, _ = abandonWritten(t, ctx, b, node)
			} else {
				go func() {
					_, _, e := b.Call(ctx, "node-a", Request{Close: strings.Repeat("c", 32)})
					waited <- e
				}()
				if e := ReadJSON(ctx, node, &a); e != nil {
					t.Fatal(e)
				}
			}
			queued, _ := abandonWritten(t, ctx, b, node)
			time.Sleep(step)
			answer(t, ctx, node, a)
			if first == "waiting" {
				if e := <-waited; e != nil {
					t.Fatal("waiting call", e)
				}
			}
			time.Sleep(step)
			alive(t, p, "a request queued behind an earlier one ended the connection at its bound from write")
			answer(t, ctx, node, queued)
			for {
				p.mu.Lock()
				n := len(p.retired)
				p.mu.Unlock()
				if n == 0 {
					break
				}
				select {
				case <-p.done:
					t.Fatal("answer to the queued call ended the connection")
				case <-ctx.Done():
					t.Fatal("answer not read")
				case <-time.After(time.Millisecond):
				}
			}
			time.Sleep(answerBound + step)
			alive(t, p, "an answered connection ended")
		})
	}
}

// The oldest request's clock restarts when the one before it is answered,
// and the rule still ends the connection when the node then leaves it
// unanswered for the bound.
func TestQueuedUnansweredCallEndsConnectionAtBoundFromOldest(t *testing.T) {
	old := answerBound
	answerBound = 600 * time.Millisecond
	t.Cleanup(func() { answerBound = old })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	b, node, p := reviewNode(t, ctx)
	a, _ := abandonWritten(t, ctx, b, node)
	abandonWritten(t, ctx, b, node)
	time.Sleep(answerBound / 2)
	answer(t, ctx, node, a)
	answered := time.Now()
	select {
	case <-p.done:
	case <-ctx.Done():
		t.Fatal("silent node kept after its oldest request passed the bound")
	}
	if elapsed := time.Since(answered); elapsed < answerBound*3/4 {
		t.Fatal("connection ended before the bound from when the request became the oldest", elapsed)
	}
}

// expire for a request that is no longer the oldest leaves the connection.
func TestStaleHeadTimerKeepsConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, node, p := reviewNode(t, ctx)
	a, _ := abandonWritten(t, ctx, b, node)
	c, _ := abandonWritten(t, ctx, b, node)
	answer(t, ctx, node, a)
	for {
		p.mu.Lock()
		head := p.head
		p.mu.Unlock()
		if head == c.Sequence {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("oldest request not advanced", head)
		case <-time.After(time.Millisecond):
		}
	}
	p.expire(a.Sequence)
	time.Sleep(50 * time.Millisecond)
	alive(t, p, "a stale head timer ended the connection")
	p.expire(c.Sequence)
	select {
	case <-p.done:
	case <-ctx.Done():
		t.Fatal("current head timer ignored")
	}
}

// The rule covers a request whose caller still waits: the connection ends at
// answerBound even when the caller would wait longer.
func TestWaitingUnansweredCallEndsConnectionAtAnswerBound(t *testing.T) {
	oldCall, oldAnswer := callBound, answerBound
	callBound, answerBound = 10*time.Second, 300*time.Millisecond
	t.Cleanup(func() { callBound, answerBound = oldCall, oldAnswer })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, node, p := reviewNode(t, ctx)
	done := make(chan error, 1)
	go func() {
		_, _, e := b.Call(ctx, "node-a", Request{Close: strings.Repeat("e", 32)})
		done <- e
	}()
	var q Request
	if e := ReadJSON(ctx, node, &q); e != nil {
		t.Fatal(e)
	}
	select {
	case <-p.done:
	case <-ctx.Done():
		t.Fatal("silent node kept while its caller waits")
	}
	if e := <-done; e == nil {
		t.Fatal("waiting call succeeded on an ended connection")
	}
}
