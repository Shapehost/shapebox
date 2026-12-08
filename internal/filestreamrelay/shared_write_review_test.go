package filestreamrelay

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/coder/websocket"
)

// reviewNode starts a broker with one node connection and returns the node's
// side of it and the broker's peer.
func reviewNode(t *testing.T, ctx context.Context) (*Broker, *websocket.Conn, *peer) {
	t.Helper()
	b := New(ctx)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{ControlProtocol}})
		if e == nil {
			b.ServeNode(r.Context(), "node-a", &x509.Certificate{}, c, func(context.Context) error { return nil })
		}
	}))
	t.Cleanup(srv.Close)
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), &websocket.DialOptions{Subprotocols: []string{ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { node.CloseNow() })
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		b.mu.Lock()
		p := b.peers["node-a"]
		b.mu.Unlock()
		if p != nil {
			return b, node, p
		}
		if time.Now().After(end) {
			t.Fatal("peer not registered")
		}
	}
}

// Concurrent callers that give up at arbitrary points never leave the node a
// sequence gap or duplicate, never end the shared connection, and release
// every pending and abandoned entry exactly once.
func TestConcurrentCancelsKeepSequenceAndConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	b, node, p := reviewNode(t, ctx)
	var frames atomic.Uint64
	nodeErr := make(chan error, 1)
	go func() {
		var answers sync.WaitGroup
		defer answers.Wait()
		for want := uint64(1); ; want++ {
			var q Request
			if e := ReadJSON(ctx, node, &q); e != nil {
				return
			}
			if q.Sequence != want {
				nodeErr <- fmt.Errorf("sequence %d, want %d", q.Sequence, want)
				return
			}
			frames.Store(want)
			_, hash, _ := q.Binding()
			answers.Add(1)
			go func() {
				defer answers.Done()
				time.Sleep(time.Duration(rand.IntN(400)) * time.Microsecond)
				WriteJSON(ctx, node, Response{ID: q.ID, RequestSHA256: hash, OK: true})
			}()
		}
	}()
	retired := func() (int, int) {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.retired), len(p.pending)
	}
	var ok, abandoned atomic.Int64
	var callers sync.WaitGroup
	for c := 0; c < 4; c++ {
		callers.Add(1)
		go func() {
			defer callers.Done()
			for i := 0; i < 150; i++ {
				// Abandoned calls the connection remembers stay below its
				// bound, so every late answer is recognised.
				for n, _ := retired(); n > 8; n, _ = retired() {
					select {
					case <-p.done:
						t.Error("shared connection ended")
						return
					case <-ctx.Done():
						t.Error("abandoned calls never answered", n)
						return
					case <-time.After(50 * time.Microsecond):
					}
				}
				callCtx, stop := context.WithTimeout(ctx, time.Duration(rand.IntN(600))*time.Microsecond)
				_, _, e := b.Call(callCtx, "node-a", Request{Close: strings.Repeat("0123456789abcdef"[i%16:i%16+1], 32)})
				stop()
				switch {
				case e == nil:
					ok.Add(1)
				case errors.Is(e, ErrUnavailable):
					abandoned.Add(1)
				default:
					t.Error("call", e)
					return
				}
			}
		}()
	}
	callers.Wait()
	for {
		n, m := retired()
		if n == 0 && m == 0 {
			break
		}
		select {
		case e := <-nodeErr:
			t.Fatal(e)
		case <-p.done:
			t.Fatal("shared connection ended")
		case <-ctx.Done():
			t.Fatal("entries kept", n, m)
		case <-time.After(time.Millisecond):
		}
	}
	select {
	case e := <-nodeErr:
		t.Fatal(e)
	case <-p.done:
		t.Fatal("shared connection ended")
	default:
	}
	p.mu.Lock()
	sent := p.sequence
	p.mu.Unlock()
	if sent != frames.Load() {
		t.Fatal("sequence", sent, "frames", frames.Load())
	}
	if len(b.slots) != 0 {
		t.Fatal("broker slots kept", len(b.slots))
	}
	if ok.Load() == 0 || abandoned.Load() == 0 {
		t.Fatal("mix not exercised", ok.Load(), abandoned.Load())
	}
	t.Log("answered", ok.Load(), "gave up", abandoned.Load(), "frames", sent)
}

// The connection never forgets an abandoned call: at maxRetired unanswered
// calls it refuses new ones instead. Answers already received do not count:
// a slow call abandoned before many quick ones keeps its late answer valid.
func TestSlowAbandonedCallOutlivesAnsweredOnes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, node, p := reviewNode(t, ctx)
	abandon := func(i int) Request {
		t.Helper()
		callCtx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			_, _, e := b.Call(callCtx, "node-a", Request{Close: strings.Repeat("0123456789abcdef"[i%16:i%16+1], 32)})
			done <- e
		}()
		var q Request
		if e := ReadJSON(ctx, node, &q); e != nil {
			t.Fatal("shared connection closed", e)
		}
		stop()
		if e := <-done; !errors.Is(e, ErrUnavailable) {
			t.Fatal("abandoned call", e)
		}
		return q
	}
	answer := func(q Request) {
		t.Helper()
		_, hash, _ := q.Binding()
		if e := WriteJSON(ctx, node, Response{ID: q.ID, RequestSHA256: hash, OK: true}); e != nil {
			t.Fatal(e)
		}
	}
	// remembered waits until the broker has read every answer sent so far,
	// so exactly n abandoned calls are still unanswered.
	remembered := func(n int) {
		t.Helper()
		for {
			p.mu.Lock()
			left := len(p.retired)
			p.mu.Unlock()
			if left == n {
				return
			}
			select {
			case <-p.done:
				t.Fatal("connection ended")
			case <-ctx.Done():
				t.Fatal("abandoned calls remembered", left, n)
			case <-time.After(time.Millisecond):
			}
		}
	}
	slow := abandon(0)
	for i := 1; i <= 2*maxRetired; i++ {
		answer(abandon(i))
		remembered(1)
	}
	answer(slow)
	done := make(chan error, 1)
	go func() { _, _, e := b.Call(ctx, "node-a", Request{Close: strings.Repeat("f", 32)}); done <- e }()
	var q Request
	if e := ReadJSON(ctx, node, &q); e != nil {
		t.Fatal("late answer to the slow call ended the connection", e)
	}
	if q.Sequence != 2*maxRetired+2 {
		t.Fatal("sequence", q.Sequence)
	}
	answer(q)
	if e := <-done; e != nil {
		t.Fatal("late answer to the slow call ended the connection", e)
	}
	select {
	case <-p.done:
		t.Fatal("connection ended")
	default:
	}

	// While maxRetired abandoned calls are unanswered, a new call is refused
	// unsent (typed ErrAnswerBacklog) instead of the oldest abandoned call
	// being forgotten: every late answer stays valid and the connection stays
	// up. Once an answer arrives, a new call is admitted with the next
	// sequence (the refused call consumed none).
	oldest := abandon(0)
	for i := 1; i < maxRetired; i++ {
		abandon(i)
	}
	refusedCtx, refusedStop := context.WithTimeout(ctx, time.Second)
	_, _, e := b.Call(refusedCtx, "node-a", Request{Close: strings.Repeat("e", 32)})
	refusedStop()
	if !errors.Is(e, noderelay.ErrAnswerBacklog) || !errors.Is(e, noderelay.ErrAnswerTimeout) {
		t.Fatal("call admitted beyond the unanswered backlog", e)
	}
	answer(oldest)
	for {
		p.mu.Lock()
		left := len(p.retired)
		p.mu.Unlock()
		if left == maxRetired-1 {
			break
		}
		select {
		case <-p.done:
			t.Fatal("answer to the oldest abandoned call ended the connection")
		case <-ctx.Done():
			t.Fatal("oldest answer not read", left)
		case <-time.After(time.Millisecond):
		}
	}
	go func() { _, _, e := b.Call(ctx, "node-a", Request{Close: strings.Repeat("d", 32)}); done <- e }()
	if e := ReadJSON(ctx, node, &q); e != nil {
		t.Fatal("connection ended", e)
	}
	if q.Sequence != 3*maxRetired+3 {
		t.Fatal("sequence after a refused call", q.Sequence)
	}
	answer(q)
	if e := <-done; e != nil {
		t.Fatal("admitted call", e)
	}
	select {
	case <-p.done:
		t.Fatal("connection ended")
	default:
	}
}
