package terminalrelay

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/noderelay"
)

// A discovery caller still waiting when callBound passes fails only its own
// call (noderelay.ErrAnswerTimeout) on a slow but answering node: its request
// was queued on the node behind an earlier slow one. The connection stays up,
// both late answers are validated and dropped, every entry is released once,
// and the next request is served on the same connection with the next
// sequence.
func TestWaitingCallerTimeoutKeepsSlowNodeConnection(t *testing.T) {
	oldCall, oldAnswer := callBound, answerBound
	t.Cleanup(func() { callBound, answerBound = oldCall, oldAnswer })
	callBound, answerBound = 300*time.Millisecond, 5*time.Second
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	slow, _ := abandonWritten(t, ctx, b, c)
	start := time.Now()
	done := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); done <- e }()
	queued, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	if e = <-done; !errors.Is(e, noderelay.ErrAnswerTimeout) {
		t.Fatal("waiting discovery past its bound", e)
	}
	if elapsed := time.Since(start); elapsed < callBound {
		t.Fatal("call failed before its bound", elapsed)
	}
	if ended(p) {
		t.Fatal("a waiting caller's own deadline ended the shared connection")
	}
	count := func() (int, int) {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(p.pending), len(p.retired)
	}
	if pending, retired := count(); pending != 0 || retired != 2 {
		t.Fatal("timed-out call not retired exactly once", pending, retired)
	}
	for _, q := range []Request{slow, queued} {
		if e = WriteResponse(ctx, c, response(q)); e != nil {
			t.Fatal(e)
		}
	}
	for {
		if _, retired := count(); retired == 0 {
			break
		}
		select {
		case <-p.ctx.Done():
			t.Fatal("late answer ended the connection")
		case <-ctx.Done():
			t.Fatal("late answers not read")
		case <-time.After(time.Millisecond):
		}
	}
	go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); done <- e }()
	next, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal("connection ended", e)
	}
	if queued.Sequence != slow.Sequence+1 || next.Sequence != queued.Sequence+1 {
		t.Fatal("sequences", slow.Sequence, queued.Sequence, next.Sequence)
	}
	if e = WriteResponse(ctx, c, response(next)); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal("next call", e)
	}
	if ended(p) {
		t.Fatal("connection ended")
	}
}

// A PTY request is not a read: when its caller still waits at callBound, its
// outcome stays unknown (ErrUnknown, never the retryable
// noderelay.ErrAnswerTimeout), and only that call is abandoned.
func TestWaitingPTYTimeoutStaysUnknown(t *testing.T) {
	oldCall, oldAnswer := callBound, answerBound
	t.Cleanup(func() { callBound, answerBound = oldCall, oldAnswer })
	callBound, answerBound = 300*time.Millisecond, 5*time.Second
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := currentPeer(t, b)
	q := fixturePTYRequest(t)
	var e error
	done := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", q); done <- e }()
	if _, e = ReadRequest(ctx, c); e != nil {
		t.Fatal(e)
	}
	if e = <-done; !errors.Is(e, ErrUnknown) || errors.Is(e, noderelay.ErrAnswerTimeout) {
		t.Fatal("waiting PTY request past its bound", e)
	}
	if ended(p) {
		t.Fatal("a waiting caller's own deadline ended the shared connection")
	}
}

func fixturePTYRequest(t *testing.T) Request {
	t.Helper()
	return signedPTYRequest(t, guestpty.Request{Version: 1, Op: "inspect", Identity: fixturePTYIdentity(t)})
}

func fixturePTYIdentity(t *testing.T) guestpty.Identity {
	t.Helper()
	d := fixtureRequest(t).Discovery
	return guestpty.Identity{SessionID: strings.Repeat("7", 32), OpenID: strings.Repeat("8", 32), ProjectID: d.ProjectID, MachineID: d.MachineID, AssignmentID: d.AssignmentID, StartOperationID: d.StartOperationID, StartCommandSHA256: d.StartCommandSHA256, NodeID: d.NodeID, NodeGenerationSHA256: d.NodeGenerationSHA256, MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: strings.Repeat("9", 32)}
}

func signedPTYRequest(t *testing.T, q guestpty.Request) Request {
	t.Helper()
	d := q.Identity
	hash, e := q.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	grant, e := signer.SignPTY(hash, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, q.Identity.SessionID, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	return Request{Sequence: 1, ID: strings.Repeat("f", 32), Version: 1, PTY: &q, Grant: grant}
}
