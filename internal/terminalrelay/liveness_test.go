package terminalrelay

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/noderelay"
)

func currentPeer(t *testing.T, b *Broker) *peer {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.peers["node-a"]
	if p == nil {
		t.Fatal("no current connection")
	}
	return p
}

// abandonWritten starts a call, waits until the node has read its request,
// gives the call up and returns the request and when the node read it.
func abandonWritten(t *testing.T, ctx context.Context, b *Broker, c *websocket.Conn) (Request, time.Time) {
	t.Helper()
	q := fixtureRequest(t)
	callCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { _, e := b.Call(callCtx, "node-a", q); done <- e }()
	sent, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	read := time.Now()
	stop()
	if e = <-done; !errors.Is(e, ErrUnknown) {
		t.Fatal("abandoned call", e)
	}
	return sent, read
}

func ended(p *peer) bool {
	select {
	case <-p.ctx.Done():
		return true
	default:
		return false
	}
}

func waitEnded(t *testing.T, ctx context.Context, p *peer, why string) {
	t.Helper()
	select {
	case <-p.ctx.Done():
	case <-ctx.Done():
		t.Fatal(why)
	}
}

// waitQueued waits until n calls wait for a slot on p.
func waitQueued(t *testing.T, ctx context.Context, b *Broker, p *peer, n int) {
	t.Helper()
	for {
		b.mu.Lock()
		got := len(p.queue)
		b.mu.Unlock()
		if got == n {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("waiting calls", got, n)
		case <-time.After(time.Millisecond):
		}
	}
}

// remembered waits until the broker has read every answer sent so far, so
// exactly n abandoned calls are still unanswered.
func remembered(t *testing.T, ctx context.Context, b *Broker, p *peer, n int) {
	t.Helper()
	for {
		b.mu.Lock()
		left := len(p.retired)
		b.mu.Unlock()
		if left == n {
			return
		}
		if ended(p) {
			t.Fatal("connection ended")
		}
		select {
		case <-ctx.Done():
			t.Fatal("abandoned calls remembered", left, n)
		case <-time.After(time.Millisecond):
		}
	}
}

// A late answer to an abandoned call is validated like any other: an invalid
// one ends the connection, as in the desktop, file stream and preview brokers.
func TestInvalidLateAnswerEndsConnection(t *testing.T) {
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	q, _ := abandonWritten(t, ctx, b, c)
	r := response(q)
	r.Discovery.AgentEpoch = "not an epoch"
	if r.ValidateFor(q) == nil {
		t.Fatal("fixture answer valid")
	}
	if e := WriteResponse(ctx, c, r); e != nil {
		t.Fatal(e)
	}
	waitEnded(t, ctx, p, "invalid late answer dropped")
}

// A call is forgotten once answered: a second answer to it is unknown and
// ends the connection.
func TestDuplicateAnswerEndsConnection(t *testing.T) {
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	done := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); done <- e }()
	q, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	if e = WriteResponse(ctx, c, response(q)); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if e = WriteResponse(ctx, c, response(q)); e != nil {
		t.Fatal(e)
	}
	waitEnded(t, ctx, p, "duplicate answer accepted")
}

// The connection never forgets an abandoned call: at window unanswered calls
// new ones wait instead. Answers already received do not count:
// a slow call abandoned before many quick ones keeps its late answer valid.
func TestSlowAbandonedCallOutlivesAnsweredOnes(t *testing.T) {
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	slow, _ := abandonWritten(t, ctx, b, c)
	for i := 1; i <= 2*maxRetired; i++ {
		q, _ := abandonWritten(t, ctx, b, c)
		if e := WriteResponse(ctx, c, response(q)); e != nil {
			t.Fatal(e)
		}
		remembered(t, ctx, b, p, 1)
	}
	if e := WriteResponse(ctx, c, response(slow)); e != nil {
		t.Fatal(e)
	}
	remembered(t, ctx, b, p, 0)
	done := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); done <- e }()
	next, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal("late answer to the slow call ended the connection", e)
	}
	if next.Sequence != 2*maxRetired+2 {
		t.Fatal("sequence", next.Sequence)
	}
	if e = WriteResponse(ctx, c, response(next)); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal("late answer to the slow call ended the connection", e)
	}

	// While window abandoned calls are unanswered, a new call waits unsent
	// (no abandoned call is ever forgotten, and nothing is written that the
	// node could not start) and fails ErrWaitTimeout at its bound. Once an
	// answer arrives, a waiting call is admitted with the next sequence.
	oldest, _ := abandonWritten(t, ctx, b, c)
	for i := 1; i < window; i++ {
		abandonWritten(t, ctx, b, c)
	}
	remembered(t, ctx, b, p, window)
	refusedCtx, refusedStop := context.WithTimeout(ctx, time.Second)
	_, e = b.Call(refusedCtx, "node-a", fixtureRequest(t))
	refusedStop()
	if !errors.Is(e, ErrWaitTimeout) {
		t.Fatal("call admitted beyond the window", e)
	}
	go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); done <- e }()
	waitQueued(t, ctx, b, p, 1)
	if e = WriteResponse(ctx, c, response(oldest)); e != nil {
		t.Fatal(e)
	}
	if next, e = ReadRequest(ctx, c); e != nil {
		t.Fatal("answer to the oldest abandoned call ended the connection", e)
	}
	if next.Sequence != 2*maxRetired+2+window+1 {
		t.Fatal("sequence after a call that waited", next.Sequence)
	}
	if e = WriteResponse(ctx, c, response(next)); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal("admitted call", e)
	}
	remembered(t, ctx, b, p, window-1)
	if ended(p) {
		t.Fatal("connection ended")
	}
}

// A node that reads requests but never answers is reconnected even when its
// callers give up or time out first: the unanswered call ends the connection
// answerBound after it was written, never when its caller stops waiting.
func TestUnansweredCallEndsConnectionAtAnswerBound(t *testing.T) {
	oldCall, oldAnswer := callBound, answerBound
	t.Cleanup(func() { callBound, answerBound = oldCall, oldAnswer })
	answerBound = 800 * time.Millisecond

	t.Run("abandoned", func(t *testing.T) {
		b, dial := fixtureBroker(t)
		c := dial()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		p := currentPeer(t, b)
		_, read := abandonWritten(t, ctx, b, c)
		if ended(p) {
			t.Fatal("a caller giving up ended the shared connection")
		}
		waitEnded(t, ctx, p, "silent node kept after its abandoned call passed the bound")
		if elapsed := time.Since(read); elapsed < answerBound/2 {
			t.Fatal("connection ended before the bound", elapsed)
		}
		if live, _ := b.Live("node-a"); live {
			t.Fatal("silent connection still current")
		}
	})
	t.Run("timed out", func(t *testing.T) {
		callBound = 150 * time.Millisecond
		b, dial := fixtureBroker(t)
		c := dial()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		p := currentPeer(t, b)
		done := make(chan error, 1)
		go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); done <- e }()
		if _, e := ReadRequest(ctx, c); e != nil {
			t.Fatal(e)
		}
		read := time.Now()
		// The fixture is a discovery, a read: its timeout is typed and
		// retryable, and still ends only the call.
		if e := <-done; !errors.Is(e, noderelay.ErrAnswerTimeout) {
			t.Fatal("timed-out call", e)
		}
		if ended(p) {
			t.Fatal("a caller timing out ended the shared connection")
		}
		waitEnded(t, ctx, p, "silent node kept after its timed-out call passed the bound")
		if elapsed := time.Since(read); elapsed < answerBound/2 {
			t.Fatal("connection ended before the bound", elapsed)
		}
	})
}

// An abandoned call answered before its bound leaves the connection serving:
// the bound applies only to calls still unanswered.
func TestAnsweredAbandonedCallKeepsConnectionPastBound(t *testing.T) {
	old := answerBound
	answerBound = 300 * time.Millisecond
	t.Cleanup(func() { answerBound = old })
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	q, _ := abandonWritten(t, ctx, b, c)
	if e := WriteResponse(ctx, c, response(q)); e != nil {
		t.Fatal(e)
	}
	remembered(t, ctx, b, p, 0)
	// A bound timer that fires as the answer arrives finds the call
	// answered and leaves the connection alone.
	b.expire("node-a", p, q.Sequence)
	time.Sleep(3 * answerBound)
	if ended(p) {
		t.Fatal("answered abandoned call ended the connection at its bound")
	}
	done := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); done <- e }()
	next, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal("connection ended", e)
	}
	if e = WriteResponse(ctx, c, response(next)); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal("call after an answered abandoned call", e)
	}
}

// A call given up before its request was written is not remembered: the node
// never saw it, so it neither owes an answer nor counts toward the window.
func TestUnwrittenAbandonedCallNotRemembered(t *testing.T) {
	old := answerBound
	answerBound = 50 * time.Millisecond
	t.Cleanup(func() { answerBound = old })
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	p.writeGate <- struct{}{}
	callCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	q := fixtureRequest(t)
	go func() { _, e := b.Call(callCtx, "node-a", q); done <- e }()
	for {
		b.mu.Lock()
		n := len(p.pending)
		b.mu.Unlock()
		if n == 1 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("call not admitted")
		case <-time.After(time.Millisecond):
		}
	}
	stop()
	if e := <-done; !errors.Is(e, ErrUnavailable) {
		t.Fatal("unwritten call", e)
	}
	<-p.writeGate
	b.mu.Lock()
	n := len(p.retired)
	b.mu.Unlock()
	if n != 0 {
		t.Fatal("unwritten call remembered")
	}
	time.Sleep(4 * answerBound)
	if ended(p) {
		t.Fatal("unwritten call ended the connection")
	}
	go func() { _, e := b.Call(ctx, "node-a", q); done <- e }()
	sent, e := ReadRequest(ctx, c)
	if e != nil || sent.Sequence != 1 {
		t.Fatal("unwritten call consumed a sequence", sent.Sequence, e)
	}
	if e = WriteResponse(ctx, c, response(sent)); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}
