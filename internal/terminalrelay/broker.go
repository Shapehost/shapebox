package terminalrelay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/noderelay"
	"github.com/coder/websocket"
	"sync"
	"time"
)

type result struct {
	response Response
	err      error
}
type pending struct {
	request Request
	done    chan result
	// written is set once the request reached the node.
	written bool
}
type peer struct {
	writeGate chan struct{}
	sequence  uint64
	conn      *websocket.Conn
	ctx       context.Context
	cancel    context.CancelFunc
	validate  func(context.Context) error
	drain     *time.Timer
	pending   map[string]*pending
	// retired holds written calls whose callers stopped waiting before the
	// node answered, so a late answer is validated and then dropped instead
	// of ending the connection. order bounds it to maxRetired, oldest first;
	// answered calls leave both.
	retired map[string]Request
	order   []string
	// head is the sequence of the oldest written request the node has not
	// answered, whether its caller waits or gave up (0: none); headTimer
	// enforces answerBound on it.
	head      uint64
	headTimer *time.Timer
}

// callBound is how long a caller waits for the node's answer, from the start
// of the call; a caller that times out abandons only its own call and never
// ends the connection (only answerBound does). A PTY request then fails with
// ErrUnknown; a discovery, a read, with noderelay.ErrAnswerTimeout. Tests
// shorten it.
var callBound = 10 * time.Second

// NodeCallBound and NodeWriteBound are the node's own limits (nodeclient
// terminal_relay.go): it ends the work for each request NodeCallBound after it
// starts the request, and gives up writing the answer after NodeWriteBound.
const (
	NodeCallBound  = 10 * time.Second
	NodeWriteBound = 5 * time.Second
)

// answerMargin covers transit and scheduling around the node's limits.
const answerMargin = 3 * time.Second

// answerBound is the connection's liveness rule: the oldest written request
// still unanswered answerBound after it became the oldest ends the connection,
// whether its caller still waits, timed out at callBound or gave up. The node
// reads requests in order and runs two at a time, so a request can wait on the
// node behind earlier ones; its clock therefore starts only once every earlier
// request was answered, when the node has a free slot and starts it. A live
// node then answers within NodeCallBound+NodeWriteBound, so a cancelled caller
// never ends the connection of a live node, however slow its helper or long
// its queue; a node that reads requests but never answers them is
// reconnected. Tests shorten it.
var answerBound = NodeCallBound + NodeWriteBound + answerMargin

// maxRetired bounds the unanswered requests a connection carries, whether
// their callers wait or gave up. Call refuses a new request with ErrBusy,
// without writing it, while the connection carries maxRetired, so an abandoned
// call is never forgotten and its late answer never ends the connection as
// unknown. retireLocked still forgets the oldest beyond the bound as a last
// resort; Call's refusal makes that unreachable.
const maxRetired = 16

// Broker routes requests to the node's current connection. A replacement
// connection (the node's make-before-break redial after certificate rotation)
// becomes current at once; the replaced connection keeps answering requests it
// already carries, bounded by noderelay.DrainBound and its periodic identity
// check. Requests on a connection that ends fail at once: discovery (a read)
// with noderelay.ErrReconnecting, a dispatched PTY request with ErrUnknown.
//
// Liveness: a caller that gives up, or times out at callBound, abandons only
// its own call; its late answer is validated and dropped. The connection ends
// when the oldest written request is still unanswered answerBound after it
// became the oldest (the node reads requests but does not answer them), when
// an answer is unknown or invalid. While it carries maxRetired unanswered
// requests, new calls are refused with ErrBusy instead.
type Broker struct {
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	closed   bool
	peers    map[string]*peer
	draining map[string][]*peer
	lost     noderelay.Lost
	count    int
}

func New(ctx context.Context) *Broker {
	ctx, cancel := context.WithCancel(ctx)
	b := &Broker{ctx: ctx, cancel: cancel, peers: map[string]*peer{}, draining: map[string][]*peer{}, lost: noderelay.Lost{}}
	go func() { <-ctx.Done(); b.Close() }()
	return b
}
func (b *Broker) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	b.cancel()
	peers := make([]*peer, 0, len(b.peers))
	for _, p := range b.peers {
		peers = append(peers, p)
		b.failLocked(p)
	}
	for _, queue := range b.draining {
		for _, p := range queue {
			peers = append(peers, p)
			b.failLocked(p)
		}
	}
	b.peers = map[string]*peer{}
	b.draining = map[string][]*peer{}
	b.mu.Unlock()
	for _, p := range peers {
		p.cancel()
		p.conn.CloseNow()
	}
}
func lost(q Request) error {
	if q.Discovery != nil {
		return noderelay.ErrReconnecting
	}
	return ErrUnknown
}
func (b *Broker) failLocked(p *peer) {
	if p.headTimer != nil {
		p.headTimer.Stop()
	}
	p.head = 0
	for id, item := range p.pending {
		delete(p.pending, id)
		b.count--
		item.done <- result{err: lost(item.request)}
	}
}

// Live reports whether node has a current connection and how many replaced
// connections are still draining.
func (b *Broker) Live(node string) (bool, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.peers[node] != nil, len(b.draining[node])
}
func (b *Broker) liveLocked(node string, p *peer) bool {
	if b.peers[node] == p {
		return true
	}
	for _, d := range b.draining[node] {
		if d == p {
			return true
		}
	}
	return false
}
func (b *Broker) remove(node string, p *peer) {
	b.mu.Lock()
	if b.peers[node] == p {
		delete(b.peers, node)
		if !b.closed {
			b.lost.Mark(node)
		}
	}
	queue := b.draining[node][:0]
	for _, d := range b.draining[node] {
		if d != p {
			queue = append(queue, d)
		}
	}
	if len(queue) == 0 {
		delete(b.draining, node)
	} else {
		b.draining[node] = queue
	}
	if p.drain != nil {
		p.drain.Stop()
	}
	b.failLocked(p)
	b.mu.Unlock()
	p.cancel()
	p.conn.CloseNow()
}

// retireLocked records a written call whose caller stopped waiting; the
// caller holds b.mu. Calls already answered leave order here, so only
// unanswered calls count toward maxRetired.
func (b *Broker) retireLocked(node string, p *peer, q Request) {
	live := p.order[:0]
	for _, id := range p.order {
		if _, ok := p.retired[id]; ok {
			live = append(live, id)
		}
	}
	p.retired[q.ID] = q
	p.order = append(live, q.ID)
	if len(p.order) > maxRetired {
		// A forgotten call's answer ends the connection when it arrives.
		delete(p.retired, p.order[0])
		p.order = p.order[1:]
	}
	b.watchHeadLocked(node, p)
}

// watchHeadLocked restarts the answerBound clock when the oldest unanswered
// written request changes; the caller holds b.mu.
func (b *Broker) watchHeadLocked(node string, p *peer) {
	var oldest uint64
	for _, item := range p.pending {
		if item.written && (oldest == 0 || item.request.Sequence < oldest) {
			oldest = item.request.Sequence
		}
	}
	for _, q := range p.retired {
		if oldest == 0 || q.Sequence < oldest {
			oldest = q.Sequence
		}
	}
	if oldest == p.head {
		return
	}
	if p.headTimer != nil {
		p.headTimer.Stop()
		p.headTimer = nil
	}
	p.head = oldest
	if oldest != 0 {
		p.headTimer = time.AfterFunc(answerBound, func() { b.expire(node, p, oldest) })
	}
}

// expire ends the connection when request head is still the oldest
// unanswered one answerBound after it became the oldest.
func (b *Broker) expire(node string, p *peer, head uint64) {
	b.mu.Lock()
	due := p.head == head && b.liveLocked(node, p)
	b.mu.Unlock()
	if due {
		b.remove(node, p)
	}
}
func validate(ctx context.Context, fn func(context.Context) error) error {
	if fn == nil {
		return ErrUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if e := fn(bounded); e != nil {
		return ErrUnavailable
	}
	if bounded.Err() != nil {
		return ErrUnavailable
	}
	return nil
}
func (b *Broker) ServeNode(ctx context.Context, node string, c *websocket.Conn, fn func(context.Context) error) error {
	if node == "" || len(node) > 128 || c == nil {
		return ErrInvalid
	}
	if c.Subprotocol() != Subprotocol {
		c.CloseNow()
		return ErrInvalid
	}
	if e := validate(ctx, fn); e != nil {
		c.CloseNow()
		return e
	}
	life, cancel := context.WithCancel(b.ctx)
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	p := &peer{writeGate: make(chan struct{}, 1), conn: c, ctx: life, cancel: cancel, validate: fn, pending: map[string]*pending{}, retired: map[string]Request{}}
	b.mu.Lock()
	old := b.peers[node]
	if b.closed || (old == nil && len(b.peers) >= 64) {
		b.mu.Unlock()
		cancel()
		c.CloseNow()
		return ErrBusy
	}
	b.peers[node] = p
	delete(b.lost, node)
	var evict *peer
	if old != nil {
		queue := append(b.draining[node], old)
		if len(queue) > noderelay.MaxDraining {
			evict, queue = queue[0], queue[1:]
			b.failLocked(evict)
		}
		b.draining[node] = queue
		old.drain = time.AfterFunc(noderelay.DrainBound, old.cancel)
	}
	b.mu.Unlock()
	if evict != nil {
		evict.cancel()
		evict.conn.CloseNow()
	}
	defer b.remove(node, p)
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-life.Done():
				c.CloseNow()
				return
			case <-ticker.C:
				if validate(life, fn) != nil {
					cancel()
					c.CloseNow()
					return
				}
			}
		}
	}()
	for {
		r, e := ReadResponse(life, c)
		if e != nil {
			return ErrUnavailable
		}
		b.mu.Lock()
		if !b.liveLocked(node, p) {
			b.mu.Unlock()
			return ErrUnavailable
		}
		item := p.pending[r.ID]
		if item == nil {
			// A late answer to an abandoned call is validated like any
			// other, then dropped; an unknown or invalid one ends the
			// connection.
			late, known := p.retired[r.ID]
			delete(p.retired, r.ID)
			b.watchHeadLocked(node, p)
			b.mu.Unlock()
			if !known || r.ValidateFor(late) != nil {
				return ErrInvalid
			}
			continue
		}
		if r.ValidateFor(item.request) != nil {
			b.mu.Unlock()
			return ErrInvalid
		}
		delete(p.pending, r.ID)
		b.count--
		b.watchHeadLocked(node, p)
		item.done <- result{response: r}
		b.mu.Unlock()
	}
}
func (b *Broker) Call(ctx context.Context, node string, q Request) (Response, error) {
	var empty Response
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, callBound)
	defer cancel()
	var token [16]byte
	if _, e := rand.Read(token[:]); e != nil {
		return empty, ErrUnavailable
	}
	q.ID = hex.EncodeToString(token[:])
	q.Version = 1
	q.Sequence = 1
	// Deep-copy all caller-owned payloads before asynchronous ownership transfer.
	raw, e := json.Marshal(q)
	if e != nil || len(raw) > MaxMessageBytes {
		return empty, ErrInvalid
	}
	var owned Request
	if e = json.Unmarshal(raw, &owned); e != nil || owned.Validate() != nil {
		return empty, ErrInvalid
	}
	q = owned
	if q.Discovery != nil && q.Discovery.NodeID != node || q.PTY != nil && q.PTY.Identity.NodeID != node {
		return empty, ErrInvalid
	}
	// Requests not yet written never reached the node. Discovery is a read, so
	// losing its connection here, or finding the node between a lost
	// connection and its redial, is reported as reconnecting; a PTY request
	// keeps ErrUnavailable, which callers already treat as not dispatched.
	notSent := ErrUnavailable
	if q.Discovery != nil {
		notSent = noderelay.ErrReconnecting
	}
	b.mu.Lock()
	p := b.peers[node]
	reconnecting := p == nil && (b.lost.Recent(node) || len(b.draining[node]) > 0)
	b.mu.Unlock()
	if p == nil {
		if reconnecting {
			return empty, notSent
		}
		return empty, ErrUnavailable
	}
	item := &pending{request: q, done: make(chan result, 1)}
	b.mu.Lock()
	if b.closed || !b.liveLocked(node, p) || p.ctx.Err() != nil {
		b.mu.Unlock()
		return empty, notSent
	}
	// Every retired call was pending first, so admitting only below
	// maxRetired keeps retired within it: no abandoned call is forgotten.
	if b.count >= 64 || len(p.pending) >= 2 || len(p.pending)+len(p.retired) >= maxRetired {
		b.mu.Unlock()
		return empty, ErrBusy
	}
	p.pending[q.ID] = item
	b.count++
	b.mu.Unlock()
	// A call never written is not remembered: the node never answers it.
	defer func() {
		b.mu.Lock()
		if p.pending[q.ID] == item {
			delete(p.pending, q.ID)
			b.count--
			if item.written {
				b.retireLocked(node, p, item.request)
			}
		}
		b.mu.Unlock()
	}()
	if e = validate(ctx, p.validate); e != nil {
		return empty, e
	}
	// Admission precedes the cancellable writer wait, bounding queued payloads.
	select {
	case p.writeGate <- struct{}{}:
	case <-ctx.Done():
		return empty, ErrUnavailable
	case <-p.ctx.Done():
		return empty, notSent
	}
	if ctx.Err() != nil || p.ctx.Err() != nil {
		<-p.writeGate
		if ctx.Err() == nil {
			return empty, notSent
		}
		return empty, ErrUnavailable
	}
	if p.sequence == ^uint64(0) {
		<-p.writeGate
		b.remove(node, p)
		return empty, ErrUnavailable
	}
	b.mu.Lock()
	if !b.liveLocked(node, p) || p.pending[q.ID] != item {
		b.mu.Unlock()
		<-p.writeGate
		return empty, notSent
	}
	p.sequence++
	q.Sequence = p.sequence
	item.request = q
	b.mu.Unlock()
	// The connection is shared by every request to the node, and
	// coder/websocket closes it when the write context ends mid-write, so the
	// frame is written under the connection's own context and a fixed bound,
	// never the caller's: a caller that gives up only stops waiting below.
	writeCtx, stop := context.WithTimeout(p.ctx, 5*time.Second)
	e = WriteRequest(writeCtx, p.conn, q)
	stop()
	if e == nil {
		// Marked before the next request can be written, so the oldest
		// written request is always known.
		b.mu.Lock()
		item.written = true
		b.watchHeadLocked(node, p)
		b.mu.Unlock()
	}
	<-p.writeGate
	if e != nil {
		b.remove(node, p)
		return empty, lost(q)
	}

	select {
	case <-ctx.Done():
		// Only this call is abandoned (the deferred cleanup retires it once);
		// the connection's liveness is answerBound's alone. A discovery is a
		// read, so its timeout while the caller still waits is the typed,
		// retryable noderelay.ErrAnswerTimeout; a PTY request's outcome stays
		// unknown.
		if q.Discovery != nil && parent.Err() == nil {
			return empty, noderelay.ErrAnswerTimeout
		}
		return empty, ErrUnknown
	case <-p.ctx.Done():
		// remove delivers the typed failure before canceling; prefer it and
		// any response read before the connection ended.
		b.mu.Lock()
		if p.pending[q.ID] == item {
			b.mu.Unlock()
			return empty, lost(q)
		}
		b.mu.Unlock()
		got := <-item.done
		return got.response, got.err
	case got := <-item.done:
		return got.response, got.err
	}
}
