package terminalrelay

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestpty"
	"github.com/coder/websocket"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fixtureRequest(t *testing.T) Request {
	t.Helper()
	c := guestpty.Discovery{Version: 1, ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("a", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("b", 64), MachineGeneration: 1, AssignmentEpoch: 1}
	h, _ := c.SHA256()
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	g, e := s.SignPTYDiscovery(h, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	return Request{Sequence: 1, Version: 1, ID: strings.Repeat("f", 32), Discovery: &c, Grant: g}
}
func response(q Request) Response {
	h, _ := q.Discovery.SHA256()
	return Response{Version: 1, ID: q.ID, Discovery: &guestpty.DiscoveryResult{Version: 1, RequestSHA256: h, AgentEpoch: strings.Repeat("e", 32), Capability: guestpty.Capability}}
}
func fixtureBroker(t *testing.T) (*Broker, func() *websocket.Conn) {
	t.Helper()
	b := New(context.Background())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
		if e != nil {
			return
		}
		_ = b.ServeNode(r.Context(), "node-a", c, func(context.Context) error { return nil })
	}))
	t.Cleanup(func() { b.Close(); server.Close() })
	return b, func() *websocket.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), &websocket.DialOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.CloseNow() })
		end := time.Now().Add(time.Second)
		for time.Now().Before(end) {
			b.mu.Lock()
			p := b.peers["node-a"]
			ok := p != nil && p.ctx.Err() == nil
			b.mu.Unlock()
			if ok {
				return c
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("peer not registered")
		return nil
	}
}
func TestBrokerRoundTripAndReplacement(t *testing.T) {
	b, dial := fixtureBroker(t)
	first := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	q := fixtureRequest(t)
	done := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", q); done <- e }()
	old, e := ReadRequest(ctx, first)
	if e != nil {
		t.Fatal(e)
	}
	if old.ID == q.ID {
		t.Fatal("caller correlation retained")
	}
	second := dial()
	if e = <-done; !errors.Is(e, ErrUnknown) {
		t.Fatal("replacement did not fail old work", e)
	}
	go func() {
		r, e := b.Call(ctx, "node-a", q)
		if e == nil && r.Discovery == nil {
			e = ErrInvalid
		}
		done <- e
	}()
	current, e := ReadRequest(ctx, second)
	if e != nil {
		t.Fatal(e)
	}
	if current.ID == old.ID {
		t.Fatal("reused correlation")
	}
	if e = WriteResponse(ctx, second, response(current)); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}
func TestBrokerPendingLimitAndCanceledLateResult(t *testing.T) {
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	q := fixtureRequest(t)
	callCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { _, e := b.Call(callCtx, "node-a", q); done <- e }()
	}
	one, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	two, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	if one.Sequence != 1 || two.Sequence != 2 {
		t.Fatal("concurrent wire order", one.Sequence, two.Sequence)
	}
	if _, e = b.Call(ctx, "node-a", q); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	stop()
	for i := 0; i < 2; i++ {
		if e = <-done; !errors.Is(e, ErrUnknown) {
			t.Fatal(e)
		}
	}
	if e = WriteResponse(ctx, c, response(one)); e != nil {
		t.Fatal(e)
	}
	if e = WriteResponse(ctx, c, response(two)); e != nil {
		t.Fatal(e)
	}
	go func() { _, e := b.Call(ctx, "node-a", q); done <- e }()
	next, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	if next.Sequence != 3 {
		t.Fatal("busy call consumed sequence", next.Sequence)
	}
	if e = WriteResponse(ctx, c, response(next)); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal("late result poisoned peer", e)
	}
}
func TestProtocolRejectsConfusedScopesAndPrivateErrors(t *testing.T) {
	q := fixtureRequest(t)
	if q.Validate() != nil {
		t.Fatal("valid fixture")
	}
	bad := q
	bad.Grant.Payload.Scope = executiongrant.ExecScope
	if bad.Validate() == nil {
		t.Fatal("scope accepted")
	}
	r := response(q)
	r.ErrorCode = "unknown"
	if r.ValidateFor(q) == nil {
		t.Fatal("failed reply leaked private payload")
	}
	r.Discovery = nil
	if r.ValidateFor(q) != nil {
		t.Fatal("generic error")
	}
	r.ErrorCode = "private transcript"
	if r.ValidateFor(q) == nil {
		t.Fatal("arbitrary diagnostic accepted")
	}
}
func TestBrokerUnknownCorrelationDisconnectsAndFailsPending(t *testing.T) {
	b, dial := fixtureBroker(t)
	c := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); done <- e }()
	q, e := ReadRequest(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	r := response(q)
	r.ID = strings.Repeat("0", 32)
	if e = WriteResponse(ctx, c, r); e != nil {
		t.Fatal(e)
	}
	if e = <-done; !errors.Is(e, ErrUnknown) {
		t.Fatal(e)
	}
	if _, e = b.Call(ctx, "node-a", fixtureRequest(t)); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
}

func TestBrokerSequenceOverflowFailsClosed(t *testing.T) {
	b, dial := fixtureBroker(t)
	_ = dial()
	b.mu.Lock()
	p := b.peers["node-a"]
	b.mu.Unlock()
	p.writeGate <- struct{}{}
	p.sequence = ^uint64(0)
	<-p.writeGate
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, e := b.Call(ctx, "node-a", fixtureRequest(t)); !errors.Is(e, ErrUnavailable) {
		t.Fatal("sequence wrapped", e)
	}
}

func TestBrokerWriterWaitIsBoundedAndCancelable(t *testing.T) {
	b, dial := fixtureBroker(t)
	conn := dial()
	b.mu.Lock()
	p := b.peers["node-a"]
	b.mu.Unlock()
	p.writeGate <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	waiting, stop := context.WithCancel(ctx)
	done := make(chan error, 2)
	q := fixtureRequest(t)
	for i := 0; i < 2; i++ {
		go func() { _, e := b.Call(waiting, "node-a", q); done <- e }()
	}
	deadline := time.Now().Add(time.Second)
	for {
		b.mu.Lock()
		n := len(p.pending)
		b.mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("waiters did not reserve")
		}
		time.Sleep(time.Millisecond)
	}
	if _, e := b.Call(ctx, "node-a", q); !errors.Is(e, ErrBusy) {
		t.Fatal("unbounded writer queue", e)
	}
	stop()
	for i := 0; i < 2; i++ {
		select {
		case e := <-done:
			if !errors.Is(e, ErrUnavailable) {
				t.Fatal(e)
			}
		case <-ctx.Done():
			t.Fatal("writer wait ignored cancellation")
		}
	}
	<-p.writeGate
	b.mu.Lock()
	n := len(p.pending)
	count := b.count
	b.mu.Unlock()
	if n != 0 || count != 0 {
		t.Fatal("canceled reservation retained")
	}
	go func() { _, e := b.Call(ctx, "node-a", q); done <- e }()
	sent, e := ReadRequest(ctx, conn)
	if e != nil || sent.Sequence != 1 {
		t.Fatal("canceled queue consumed sequence", sent.Sequence, e)
	}
	if e = WriteResponse(ctx, conn, response(sent)); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}
