package terminalrelay

import (
	"context"
	"errors"
	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/shapehost/shapebox/internal/noderelaytest"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fixtureRequest(t *testing.T) Request {
	t.Helper()
	return projectRequest(t, strings.Repeat("1", 32))
}

// projectRequest is a signed discovery request of project on node-a.
func projectRequest(t *testing.T, project string) Request {
	t.Helper()
	c := guestpty.Discovery{Version: 1, ProjectID: project, MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("a", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("b", 64), MachineGeneration: 1, AssignmentEpoch: 1}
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

// fixtureBroker serves one node. Every fixture request is of one project, so
// the broker gives one project the whole window (as with project_percent
// 100); the fair-share tests (fairshare_test.go) use the default share.
func fixtureBroker(t *testing.T) (*Broker, func() *websocket.Conn) {
	t.Helper()
	b := New(context.Background())
	if e := b.SetProjectPercent(100); e != nil {
		t.Fatal(e)
	}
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
		b.mu.Lock()
		previous := b.peers["node-a"]
		b.mu.Unlock()
		c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), &websocket.DialOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.CloseNow() })
		end := time.Now().Add(time.Second)
		for time.Now().Before(end) {
			b.mu.Lock()
			p := b.peers["node-a"]
			ok := p != nil && p != previous && p.ctx.Err() == nil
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
	// Make-before-break: the replaced connection drains and still answers the
	// request it carries.
	if live, draining := b.Live("node-a"); !live || draining != 1 {
		t.Fatal("replaced connection not draining", live, draining)
	}
	if e = WriteResponse(ctx, first, response(old)); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal("replacement failed in-flight work", e)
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
	// A third call waits, unsent, for a free slot and fails at its bound.
	short, done3 := context.WithTimeout(ctx, 100*time.Millisecond)
	_, e = b.Call(short, "node-a", q)
	done3()
	if !errors.Is(e, ErrWaitTimeout) || !errors.Is(e, ErrUnavailable) || !errors.Is(e, noderelay.ErrAnswerTimeout) || errors.Is(e, ErrBusy) {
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
	if e = <-done; !errors.Is(e, noderelay.ErrReconnecting) {
		t.Fatal(e)
	}
	if _, e = b.Call(ctx, "node-a", fixtureRequest(t)); !errors.Is(e, noderelay.ErrReconnecting) {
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
	short, shortStop := context.WithTimeout(ctx, 100*time.Millisecond)
	_, e := b.Call(short, "node-a", q)
	shortStop()
	if !errors.Is(e, ErrWaitTimeout) {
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

// A dropped connection fails waiters at once, typed by what the request was:
// discovery (a read) is reconnecting, a dispatched PTY request stays unknown.
// New requests reach the replacement as soon as it registers.
func TestBrokerDroppedConnectionFailsFastAndReplacementServes(t *testing.T) {
	b, dial := fixtureBroker(t)
	first := dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); done <- e }()
	if _, e := ReadRequest(ctx, first); e != nil {
		t.Fatal(e)
	}
	start := time.Now()
	first.CloseNow()
	if e := <-done; !errors.Is(e, noderelay.ErrReconnecting) || time.Since(start) > 2*time.Second {
		t.Fatal("dropped connection did not fail fast with a typed error", e, time.Since(start))
	}
	if _, e := b.Call(ctx, "node-a", fixtureRequest(t)); !errors.Is(e, noderelay.ErrReconnecting) {
		t.Fatal("discovery between drop and redial", e)
	}
	second := dial()
	go func() { _, e := b.Call(ctx, "node-a", fixtureRequest(t)); done <- e }()
	q, e := ReadRequest(ctx, second)
	if e != nil {
		t.Fatal(e)
	}
	if e = WriteResponse(ctx, second, response(q)); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal("replacement did not serve", e)
	}
	b.mu.Lock()
	b.peers["node-a"].pending["x"] = &pending{request: Request{PTY: &guestpty.Request{}}, done: make(chan result, 1)}
	b.count++
	item := b.peers["node-a"].pending["x"]
	b.mu.Unlock()
	second.CloseNow()
	select {
	case got := <-item.done:
		if !errors.Is(got.err, ErrUnknown) {
			t.Fatal("dispatched PTY request must stay unknown", got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dispatched PTY waiter not failed")
	}
}

// Replacements beyond MaxDraining close the oldest draining connection.
func TestBrokerDrainingConnectionsBounded(t *testing.T) {
	b, dial := fixtureBroker(t)
	conns := []*websocket.Conn{dial()}
	for i := 0; i < noderelay.MaxDraining+1; i++ {
		conns = append(conns, dial())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, _, e := conns[0].Read(ctx); e == nil {
		t.Fatal("oldest draining connection kept")
	}
	end := time.Now().Add(2 * time.Second)
	for {
		live, draining := b.Live("node-a")
		if live && draining == noderelay.MaxDraining {
			break
		}
		if time.Now().After(end) {
			t.Fatal("draining bound", live, draining)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A caller that gives up while its request frame is being written must not
// close the node connection every other request shares: coder/websocket
// closes a connection whose write context ends before the write returns. The
// listener pauses the broker's write after the frame reached the node.
func TestCallerCancelDuringWriteKeepsSharedConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b := New(ctx)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
		if e == nil {
			_ = b.ServeNode(r.Context(), "node-a", c, func(context.Context) error { return nil })
		}
	}))
	pause := noderelaytest.Wrap(srv.Listener)
	srv.Listener = pause
	srv.Start()
	t.Cleanup(func() { pause.Resume(); b.Close(); srv.Close() })
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), &websocket.DialOptions{Subprotocols: []string{Subprotocol}, CompressionMode: websocket.CompressionDisabled})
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
	q := fixtureRequest(t)
	pause.Pause()
	callCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { _, e := b.Call(callCtx, "node-a", q); done <- e }()
	select {
	case <-pause.Sent:
	case <-ctx.Done():
		t.Fatal("request not written")
	}
	stop()
	pause.Resume()
	if e = <-done; !errors.Is(e, ErrUnknown) {
		t.Fatal("canceled dispatched call", e)
	}
	first, e := ReadRequest(ctx, node)
	if e != nil {
		t.Fatal(e)
	}
	if e = WriteResponse(ctx, node, response(first)); e != nil {
		t.Fatal("late answer to the canceled call", e)
	}
	go func() {
		r, e := b.Call(ctx, "node-a", q)
		if e == nil && r.Discovery == nil {
			e = ErrInvalid
		}
		done <- e
	}()
	next, e := ReadRequest(ctx, node)
	if e != nil {
		t.Fatal("shared connection closed by a canceled caller", e)
	}
	if next.Sequence != 2 {
		t.Fatal("sequence", next.Sequence)
	}
	if e = WriteResponse(ctx, node, response(next)); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal("request after a canceled caller", e)
	}
	b.mu.Lock()
	same := b.peers["node-a"] == p && p.ctx.Err() == nil
	b.mu.Unlock()
	if !same {
		t.Fatal("connection replaced or ended")
	}
}

func TestReplacementBeforeDispatch(t *testing.T) {
	for _, tc := range []struct {
		name    string
		request Request
		want    error
	}{
		{"pty", fixturePTYRequest(t), ErrUnavailable},
		{"discovery", fixtureRequest(t), noderelay.ErrReconnecting},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, dial := fixtureBroker(t)
			dial()
			old := currentPeer(t, b)
			old.writeGate <- struct{}{}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { _, e := b.Call(ctx, "node-a", tc.request); done <- e }()
			for {
				b.mu.Lock()
				admitted := len(old.pending) == 1
				b.mu.Unlock()
				if admitted {
					break
				}
				if ctx.Err() != nil {
					t.Fatal("call never admitted")
				}
				time.Sleep(time.Millisecond)
			}
			replacement := dial()
			<-old.writeGate
			select {
			case e := <-done:
				if !errors.Is(e, tc.want) {
					t.Fatalf("got %v, want %v", e, tc.want)
				}
			case <-time.After(time.Second):
				t.Fatal("unsent call still waiting after replacement")
			}
			b.mu.Lock()
			clean := old.sequence == 0 && len(old.pending) == 0 && len(old.retired) == 0 && b.count == 0
			b.mu.Unlock()
			if !clean {
				t.Fatal("unsent call consumed a sequence or retained a slot")
			}
			q := fixtureRequest(t)
			go func() { _, e := b.Call(ctx, "node-a", q); done <- e }()
			next, e := ReadRequest(ctx, replacement)
			if e != nil || next.Sequence != 1 || next.Discovery == nil {
				t.Fatal("unexpected first request on replacement", next.Sequence, e)
			}
			if e = WriteResponse(ctx, replacement, response(next)); e != nil {
				t.Fatal(e)
			}
			if e = <-done; e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestTerminalGrantRejectsUnrelatedIDs(t *testing.T) {
	for _, q := range []Request{fixtureRequest(t), fixturePTYRequest(t)} {
		if e := q.Validate(); e != nil {
			t.Fatal(e)
		}
		p := &q.Grant.Payload
		for name, field := range map[string]*string{
			"preview route":      &p.PreviewRouteID,
			"preview attachment": &p.PreviewAttachmentID,
			"desktop session":    &p.DesktopSessionID,
			"desktop attachment": &p.DesktopAttachmentID,
			"file transfer":      &p.FileTransferID,
		} {
			*field = strings.Repeat("a", 32)
			if q.Validate() == nil {
				t.Errorf("%s accepted %s ID", p.Scope, name)
			}
			*field = ""
		}
	}
}
