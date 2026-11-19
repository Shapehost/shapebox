package terminalrelay

import (
	"context"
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

func answered(t *testing.T, ctx context.Context, b *Broker, p *peer, c *websocket.Conn, q Request) {
	t.Helper()
	if e := WriteResponse(ctx, c, response(q)); e != nil {
		t.Fatal(e)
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
			b, dial := fixtureBroker(t)
			c := dial()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			p := currentPeer(t, b)
			var a Request
			waited := make(chan error, 1)
			if first == "abandoned" {
				a, _ = abandonWritten(t, ctx, b, c)
			} else {
				go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); waited <- e }()
				var e error
				if a, e = ReadRequest(ctx, c); e != nil {
					t.Fatal(e)
				}
			}
			queued, _ := abandonWritten(t, ctx, b, c)
			time.Sleep(step)
			answered(t, ctx, b, p, c, a)
			if first == "waiting" {
				if e := <-waited; e != nil {
					t.Fatal("waiting call", e)
				}
			}
			time.Sleep(step)
			if ended(p) {
				t.Fatal("a request queued behind an earlier one ended the connection at its bound from write")
			}
			answered(t, ctx, b, p, c, queued)
			remembered(t, ctx, b, p, 0)
			time.Sleep(answerBound + step)
			if ended(p) {
				t.Fatal("an answered connection ended")
			}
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
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	a, _ := abandonWritten(t, ctx, b, c)
	abandonWritten(t, ctx, b, c)
	time.Sleep(answerBound / 2)
	answered(t, ctx, b, p, c, a)
	at := time.Now()
	waitEnded(t, ctx, p, "silent node kept after its oldest request passed the bound")
	if elapsed := time.Since(at); elapsed < answerBound*3/4 {
		t.Fatal("connection ended before the bound from when the request became the oldest", elapsed)
	}
	if live, _ := b.Live("node-a"); live {
		t.Fatal("silent connection still current")
	}
}

// expire for a request that is no longer the oldest leaves the connection; a
// connection that ended stops its timer.
func TestStaleHeadTimerKeepsConnection(t *testing.T) {
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	a, _ := abandonWritten(t, ctx, b, c)
	next, _ := abandonWritten(t, ctx, b, c)
	answered(t, ctx, b, p, c, a)
	remembered(t, ctx, b, p, 1)
	b.mu.Lock()
	head := p.head
	b.mu.Unlock()
	if head != next.Sequence {
		t.Fatal("oldest request not advanced", head)
	}
	b.expire("node-a", p, a.Sequence)
	time.Sleep(50 * time.Millisecond)
	if ended(p) {
		t.Fatal("a stale head timer ended the connection")
	}
	b.expire("node-a", p, next.Sequence)
	waitEnded(t, ctx, p, "current head timer ignored")
	b.mu.Lock()
	head, timer := p.head, p.headTimer
	b.mu.Unlock()
	if head != 0 || timer == nil || timer.Stop() {
		t.Fatal("ended connection kept its head timer armed", head)
	}
}

// The rule covers a request whose caller still waits: the connection ends at
// answerBound even when the caller would wait longer.
func TestWaitingUnansweredCallEndsConnectionAtAnswerBound(t *testing.T) {
	oldCall, oldAnswer := callBound, answerBound
	callBound, answerBound = 10*time.Second, 300*time.Millisecond
	t.Cleanup(func() { callBound, answerBound = oldCall, oldAnswer })
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	done := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); done <- e }()
	if _, e := ReadRequest(ctx, c); e != nil {
		t.Fatal(e)
	}
	waitEnded(t, ctx, p, "silent node kept while its caller waits")
	if e := <-done; e == nil {
		t.Fatal("waiting call succeeded on an ended connection")
	}
}

// A request admitted but not yet written is not the oldest written request:
// the node has not seen it, so no clock runs for it while it waits to be
// written, even when an earlier answer moves the oldest request on.
func TestUnwrittenCallNotTimed(t *testing.T) {
	old := answerBound
	answerBound = 200 * time.Millisecond
	t.Cleanup(func() { answerBound = old })
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	first := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); first <- e }()
	a, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	p.writeGate <- struct{}{}
	second := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); second <- e }()
	for {
		b.mu.Lock()
		n := len(p.pending)
		b.mu.Unlock()
		if n == 2 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("second call not admitted")
		case <-time.After(time.Millisecond):
		}
	}
	answered(t, ctx, b, p, c, a)
	if e = <-first; e != nil {
		t.Fatal(e)
	}
	time.Sleep(4 * answerBound)
	if ended(p) {
		t.Fatal("a request not yet written was timed")
	}
	<-p.writeGate
	q, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	answered(t, ctx, b, p, c, q)
	if e = <-second; e != nil {
		t.Fatal(e)
	}
}
