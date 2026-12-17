package previewrelay

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/noderelay"
)

// headroomNode connects a fake node named name to b. Calls whose Close id
// starts with "a" (the stand-ins for opens whose guest never accepts the
// port) are answered only when stall closes; every other call is answered at
// once.
func headroomNode(t *testing.T, ctx context.Context, b *Broker, name string, stall <-chan struct{}) {
	t.Helper()
	served := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{ControlProtocol}})
		if e == nil {
			defer close(served)
			b.ServeNode(r.Context(), name, &x509.Certificate{}, c, func(context.Context) error { return nil })
		}
	}))
	t.Cleanup(server.Close)
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), &websocket.DialOptions{Subprotocols: []string{ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		node.CloseNow()
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Error("headroom peer did not stop", name)
		}
	})
	var write sync.Mutex
	go func() {
		for {
			var q Request
			if ReadJSON(ctx, node, &q) != nil {
				return
			}
			_, hash, _ := q.Binding()
			go func() {
				if strings.HasPrefix(q.Close, "a") {
					select {
					case <-stall:
					case <-ctx.Done():
						return
					}
				}
				write.Lock()
				defer write.Unlock()
				WriteJSON(ctx, node, Response{ID: q.ID, RequestSHA256: hash, OK: true})
			}()
		}
	}()
	if e = node.Ping(ctx); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(5 * time.Second)
	for live, _ := b.Live(name); !live; live, _ = b.Live(name) {
		if time.Now().After(deadline) {
			t.Fatal("node not live", name)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// SEC-60: however many tenants stall their opens (a guest that never accepts
// the port holds its open call up to the node's 8 s timer), the opens Reserve
// admits never take every call of a node connection or of the broker: the
// renewals and closes of streams already open still reach every node. A
// refused renewal would end another tenant's live stream.
func TestReservedOpensLeaveCallsForRenewals(t *testing.T) {
	// One node: its connection's calls; eight nodes: the broker's calls.
	for _, c := range []struct{ nodes, reserved int }{{1, NodeOpens}, {8, PendingCapacity}} {
		t.Run(fmt.Sprint(c.nodes, "-nodes"), func(t *testing.T) { reservedOpensLeaveCalls(t, c.nodes, c.reserved) })
	}
}

func reservedOpensLeaveCalls(t *testing.T, nodes, reserved int) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	var calls sync.WaitGroup
	// Drain all callers before another test can change the relay timers.
	defer calls.Wait()
	defer cancel()
	b := New(ctx)
	stall := make(chan struct{})
	defer close(stall)
	for i := 0; i < nodes; i++ {
		headroomNode(t, ctx, b, sec60Node(i), stall)
	}
	// Reserve greedily: every attempt is a distinct user of a distinct
	// project (the most a set of colluding tenants can spread), on the nodes
	// in turn, until the process table refuses.
	var held []*Pairing
	var on []string
	for i := 0; i < 4*nodes; i++ {
		node := sec60Node(i % nodes)
		p, _, ok := b.Reserve(node, fmt.Sprint("user-", i), fmt.Sprint("project-", i))
		if ok {
			held = append(held, p)
			on = append(on, node)
		}
	}
	if len(held) != reserved {
		t.Fatal("reserved", len(held))
	}
	perNode := map[string]int{}
	for _, node := range on {
		perNode[node]++
		if perNode[node] >= NodeCalls {
			t.Fatal("reserved opens take every call of", node)
		}
	}
	// Each reserved open holds one call in flight, never answered.
	for i, node := range on {
		id := fmt.Sprintf("a%031x", i)
		calls.Go(func() { b.Call(ctx, node, Request{Close: id}) })
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		inFlight := 0
		b.mu.Lock()
		for _, p := range b.peers {
			p.mu.Lock()
			inFlight += len(p.pending)
			p.mu.Unlock()
		}
		b.mu.Unlock()
		if inFlight == len(on) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stalled opens not in flight", inFlight)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// A renewal or close on every node is written and answered.
	for i := 0; i < nodes; i++ {
		id := fmt.Sprintf("b%031x", i)
		if _, _, e := b.Call(ctx, sec60Node(i), Request{Close: id}); e != nil {
			t.Fatal("renewal refused on", sec60Node(i), e, Unsent(e))
		}
	}
	for _, p := range held {
		p.Release()
	}
}

// SEC-60: a Call refused because the broker's CallSlots are all in flight
// never wrote its request, so it is typed Unsent (its attachment is
// discarded).
func TestCallSlotsRefusalIsUnsent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	var calls sync.WaitGroup
	// Drain all callers before another test can change the relay timers.
	defer calls.Wait()
	defer cancel()
	b := New(ctx)
	stall := make(chan struct{})
	defer close(stall)
	nodes := CallSlots/NodeCalls + 1
	for i := 0; i < nodes; i++ {
		headroomNode(t, ctx, b, sec60Node(i), stall)
	}
	for i := 0; i < CallSlots; i++ {
		node, id := sec60Node(i/NodeCalls), fmt.Sprintf("a%031x", i)
		calls.Go(func() { b.Call(ctx, node, Request{Close: id}) })
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(b.slots) < CallSlots {
		if time.Now().After(deadline) {
			t.Fatal("calls not in flight", len(b.slots))
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, _, e := b.Call(ctx, sec60Node(nodes-1), Request{Close: fmt.Sprintf("b%031x", 0)}); !Unsent(e) || !errors.Is(e, ErrUnavailable) {
		t.Fatal("full broker", e)
	}
}

// closedConn returns a WebSocket connection that is already closed, so every
// write on it fails with net.ErrClosed. coder/websocket re-checks the closed
// state after it takes its write lock, so the failure does not depend on
// which ready select case wins (an ended write context has no such re-check:
// TST-150).
func closedConn(t *testing.T, ctx context.Context) *websocket.Conn {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, nil)
		if e == nil {
			c.Read(r.Context())
			c.CloseNow()
		}
	}))
	t.Cleanup(server.Close)
	c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if e != nil {
		t.Fatal(e)
	}
	c.CloseNow()
	return c
}

// SEC-60: a request whose write to the node connection failed may have
// reached the node (a partial frame, or a frame the node read before the
// connection broke), so it is never typed Unsent: its attachment is kept,
// not deleted.
func TestCallWriteFailureIsNotUnsent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	b := New(ctx)
	stall := make(chan struct{})
	defer close(stall)
	headroomNode(t, ctx, b, "node-0", stall)
	b.mu.Lock()
	p := b.peers["node-0"]
	b.mu.Unlock()
	// The peer stays registered and its context live, but its connection is
	// closed: the call is admitted, its sequence committed, and then the
	// write fails every time. (Ending the write context instead is not
	// enough: the frame is sometimes written and answered, and Call then
	// truthfully returns nil.)
	closed := closedConn(t, ctx)
	p.mu.Lock()
	p.conn = closed
	p.mu.Unlock()
	// The peer is still serving, so the error below is the failed write, not
	// the return for a connection that ended while the call waited.
	select {
	case <-p.done:
		t.Fatal("peer ended before the call")
	default:
	}
	_, _, e := b.Call(ctx, "node-0", Request{Close: fmt.Sprintf("b%031x", 0)})
	if e == nil || Unsent(e) || !errors.Is(e, noderelay.ErrReconnecting) {
		t.Fatal("failed write", e)
	}
	p.mu.Lock()
	sequence := p.sequence
	p.mu.Unlock()
	if sequence != 1 {
		t.Fatal("the call did not reach the write", sequence)
	}
}
