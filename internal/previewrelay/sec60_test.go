package previewrelay

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"github.com/coder/websocket"
	"net/http"
	"net/http/httptest"
)

func sec60Node(i int) string { return fmt.Sprint("node-", i) }

// SEC-60: the process's pending-pairing table is shared per user and per
// project (default shares: a user 2, a project 4 of 8), so one tenant cannot
// take it from another.
func TestReservePendingTableFairShares(t *testing.T) {
	b := New(context.Background())
	if PendingCapacity != 8 || 2*PendingCapacity > CallSlots || PendingCapacity > DataCapacity {
		t.Fatal("pending capacity", PendingCapacity)
	}
	var held []*Pairing
	take := func(node int, user, project string) (*Pairing, streamlimit.Scope, bool) {
		p, scope, ok := b.Reserve(sec60Node(node), user, project)
		if ok {
			held = append(held, p)
		}
		return p, scope, ok
	}
	// Distinct nodes isolate the process table from the per-node shares.
	node := 0
	next := func() int { node++; return node }
	for i := 0; i < 2; i++ {
		if _, scope, ok := take(next(), "user-a", "project-a"); !ok {
			t.Fatal("user share", i, scope)
		}
	}
	if _, scope, ok := take(next(), "user-a", "project-b"); ok || scope != streamlimit.ScopeUser {
		t.Fatal("one user took more than its share across projects", scope)
	}
	for i := 0; i < 2; i++ {
		if _, scope, ok := take(next(), "user-b", "project-a"); !ok {
			t.Fatal("second user", i, scope)
		}
	}
	if _, scope, ok := take(next(), "user-c", "project-a"); ok || scope != streamlimit.ScopeProject {
		t.Fatal("one project took more than its share", scope)
	}
	// The other tenant still has half of the table.
	for i := 0; i < 4; i++ {
		user := fmt.Sprint("user-x", i/2)
		if _, scope, ok := take(next(), user, "project-x"); !ok {
			t.Fatal("other tenant starved", i, scope)
		}
	}
	if _, scope, ok := take(next(), "user-z", "project-z"); ok || scope != streamlimit.ScopeGlobal {
		t.Fatal("table bound", scope)
	}
	if b.Pending() != 8 {
		t.Fatal("pending", b.Pending())
	}
	for _, p := range held {
		p.Release()
		p.Release()
	}
	if b.Pending() != 0 || len(b.opens) != 0 {
		t.Fatal("release", b.Pending(), len(b.opens))
	}
}

// SEC-60: pending opens take at most a project share (2 of NodeCalls) of one
// node connection's in-flight calls, and NodeOpens (3) in all, so a tenant
// whose guest never accepts the port cannot refuse other tenants' calls on a
// shared node.
func TestReserveNodeProjectShare(t *testing.T) {
	b := New(context.Background())
	var held []*Pairing
	for i := 0; i < 2; i++ {
		p, scope, ok := b.Reserve("node-a", fmt.Sprint("user-", i), "project-a")
		if !ok {
			t.Fatal("node share", i, scope)
		}
		held = append(held, p)
	}
	if _, scope, ok := b.Reserve("node-a", "user-9", "project-a"); ok || scope != streamlimit.ScopeProject {
		t.Fatal("project took more than its node share", scope)
	}
	// The refused reservation returned its process-table slot.
	if b.Pending() != 2 {
		t.Fatal("refused node reservation kept a pending slot", b.Pending())
	}
	// Another project on the same node, and the same project on another node.
	p, scope, ok := b.Reserve("node-a", "user-b", "project-b")
	if !ok {
		t.Fatal("other project starved on a shared node", scope)
	}
	held = append(held, p)
	if p, scope, ok = b.Reserve("node-b", "user-0", "project-a"); !ok {
		t.Fatal("node share leaked across nodes", scope)
	}
	held = append(held, p)
	// The node's fourth call stays free for renewals and closes.
	if _, scope, ok = b.Reserve("node-a", "user-c", "project-c"); ok || scope != streamlimit.ScopeGlobal {
		t.Fatal("node bound", scope)
	}
	// A project at its share is refused for its share, not the node bound.
	if _, scope, ok = b.Reserve("node-a", "user-9", "project-a"); ok || scope != streamlimit.ScopeProject {
		t.Fatal("project scope on a full node", scope)
	}
	if b.Pending() != 4 {
		t.Fatal("refused node reservations kept pending slots", b.Pending())
	}
	if p, _, ok = b.Reserve("", "user-d", "project-d"); !ok {
		t.Fatal("empty node")
	} else if _, _, _, e := p.Prepare(context.Background(), "", strings.Repeat("a", 32), strings.Repeat("b", 64)); e == nil {
		t.Fatal("pairing prepared without node")
	}
	for _, p := range held {
		p.Release()
	}
	if b.Pending() != 0 || len(b.opens) != 0 {
		t.Fatal("node pools kept", b.Pending(), len(b.opens))
	}
}

// A reservation is returned exactly once on every path: Release, a refused
// Prepare, the data hello (Consume), and cleanup.
func TestPairingReleasedExactlyOnce(t *testing.T) {
	b := New(context.Background())
	a, h := strings.Repeat("a", 32), strings.Repeat("b", 64)
	// Released before prepare: Prepare is refused and does not release again.
	p, _, _ := b.Reserve("node-a", "user", "project")
	p.Release()
	if _, _, _, e := p.Prepare(context.Background(), "node-a", a, h); e == nil {
		t.Fatal("released pairing prepared")
	}
	// Refused prepares (other node, invalid input, cancelled context) release.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		ctx              context.Context
		node, attachment string
	}{{context.Background(), "node-b", a}, {context.Background(), "node-a", "bad"}, {cancelled, "node-a", a}} {
		p, _, ok := b.Reserve("node-a", "user", "project")
		if !ok {
			t.Fatal("reserve")
		}
		if _, _, _, e := p.Prepare(c.ctx, c.node, c.attachment, h); e == nil {
			t.Fatal("prepare accepted", c.node, c.attachment)
		}
		p.Release()
	}
	if b.Pending() != 0 {
		t.Fatal("refused prepare kept its reservation", b.Pending())
	}
	// Prepared then consumed: the hello ends the pending state; cleanup and a
	// late Release do not release twice.
	p, _, _ = b.Reserve("node-a", "user", "project")
	nonce, d, cleanup, e := p.Prepare(context.Background(), "node-a", a, h)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = p.Prepare(context.Background(), "node-a", a, h); e == nil {
		t.Fatal("pairing prepared twice")
	}
	if b.Pending() != 1 {
		t.Fatal("prepared pairing not pending", b.Pending())
	}
	if got, e := b.Consume("node-a", DataHello{nonce, a, h}); e != nil || got != d {
		t.Fatal(e)
	}
	if b.Pending() != 0 {
		t.Fatal("consumed pairing still pending", b.Pending())
	}
	cleanup()
	cleanup()
	p.Release()
	// A double release would let the table exceed its bound.
	var held []*Pairing
	for i := 0; i < PendingCapacity; i++ {
		p, scope, ok := b.Reserve(sec60Node(i), fmt.Sprint("user-", i), fmt.Sprint("project-", i))
		if !ok {
			t.Fatal("reserve", i, scope)
		}
		held = append(held, p)
	}
	if _, _, ok := b.Reserve("node-x", "user-x", "project-x"); ok {
		t.Fatal("table exceeded its bound after releases")
	}
	for _, p := range held {
		p.Release()
	}
	// Prepared, never consumed: cleanup releases.
	p, _, _ = b.Reserve("node-a", "user", "project")
	if _, _, cleanup, e = p.Prepare(context.Background(), "node-a", a, h); e != nil {
		t.Fatal(e)
	}
	p.Release()
	if b.Pending() != 1 {
		t.Fatal("Release after Prepare returned the prepared reservation")
	}
	cleanup()
	if b.Pending() != 0 || len(b.opens) != 0 {
		t.Fatal("cleanup", b.Pending(), len(b.opens))
	}
}

// SEC-60: a Call refused before its request frame is written is typed Unsent
// (and still unwraps to its refusal); a call the node received is not.
func TestCallUnsentOnlyBeforeWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b := New(ctx)
	d := testDiscovery()
	if _, _, e := b.Call(ctx, "node-a", Request{Discovery: &d}); !Unsent(e) || !errors.Is(e, ErrUnavailable) {
		t.Fatal("no connection", e)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{ControlProtocol}})
		if e == nil {
			b.ServeNode(r.Context(), "node-a", &x509.Certificate{}, c, func(context.Context) error { return nil })
		}
	}))
	defer server.Close()
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), &websocket.DialOptions{Subprotocols: []string{ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	received := make(chan Request, 8)
	answer := make(chan bool)
	go func() {
		for {
			var q Request
			if ReadJSON(ctx, node, &q) != nil {
				return
			}
			received <- q
			ok, live := <-answer
			if !live {
				return
			}
			_, hash, _ := q.Binding()
			WriteJSON(ctx, node, Response{ID: q.ID, RequestSHA256: hash, OK: ok})
		}
	}()
	if e = node.Ping(ctx); e != nil {
		t.Fatal(e)
	}
	// Received and refused by the node: not unsent.
	done := make(chan error, 1)
	go func() { _, _, e := b.Call(ctx, "node-a", Request{Discovery: &d}); done <- e }()
	<-received
	answer <- false
	if e = <-done; e == nil || Unsent(e) {
		t.Fatal("received call typed unsent", e)
	}
	// A caller cancelled before the write: unsent.
	stopped, stop := context.WithCancel(ctx)
	stop()
	if _, _, e = b.Call(stopped, "node-a", Request{Discovery: &d}); !Unsent(e) {
		t.Fatal("cancelled before write", e)
	}
	// NodeCalls calls in flight: the next is refused before its write.
	results := make(chan error, NodeCalls)
	for i := 0; i < NodeCalls; i++ {
		go func() { _, _, e := b.Call(ctx, "node-a", Request{Discovery: &d}); results <- e }()
	}
	deadline := time.After(5 * time.Second)
	for waiting := true; waiting; {
		b.mu.Lock()
		p := b.peers["node-a"]
		b.mu.Unlock()
		p.mu.Lock()
		waiting = len(p.pending) < NodeCalls
		p.mu.Unlock()
		select {
		case <-deadline:
			t.Fatal("calls not in flight")
		case <-time.After(5 * time.Millisecond):
		}
	}
	if _, _, e = b.Call(ctx, "node-a", Request{Discovery: &d}); !Unsent(e) || !errors.Is(e, ErrUnavailable) {
		t.Fatal("full connection", e)
	}
	for i := 0; i < NodeCalls; i++ {
		<-received
		answer <- false
	}
	for i := 0; i < NodeCalls; i++ {
		if e := <-results; !errors.Is(e, ErrUnavailable) || Unsent(e) {
			t.Fatal("received call", e)
		}
	}
	close(answer)
	if Unsent(noderelay.ErrAnswerTimeout) || Unsent(nil) {
		t.Fatal("plain errors typed unsent")
	}
}
