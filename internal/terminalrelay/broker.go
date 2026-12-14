package terminalrelay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/noderelay"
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
	// queue holds the calls waiting for a call slot on this connection,
	// in admission order (admitLocked, admittedLocked).
	queue []*waiter
}

// waiter is one call waiting for a call slot.
type waiter struct{ project string }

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

// maxRetired bounds the abandoned calls a connection remembers. Call admits a
// request only while the connection carries fewer than window unanswered
// requests, whether their callers wait or gave up, so an abandoned call is
// never forgotten and its late answer never ends the connection as unknown.
// retireLocked still forgets the oldest beyond maxRetired as a last resort;
// the window makes that unreachable.
const maxRetired = 16

// window is the node's call concurrency (nodeclient terminal_relay.go runs two
// requests at a time and reads the next only when one ends). A connection
// carries at most window unanswered requests (callers waiting, plus abandoned
// calls the node still runs), so every request written can start on the node
// at once and none waits there behind another project's request.
const window = 2

// maxCalls bounds the admitted calls of the whole process, over all nodes.
const maxCalls = 64

// maxProjectWaiting bounds one project's calls waiting for a slot on one
// connection. Only a call beyond it is refused (ErrBusy), and that count
// depends on the project's own calls alone (BRW-81).
const maxProjectWaiting = 16

// ErrWaitTimeout is a call that found no free call slot before its bound
// ended. It was never written, so it never reached the node (ErrUnavailable),
// and it is answered like a node that did not answer in time
// (noderelay.ErrAnswerTimeout): the busy node is not attributed to anyone.
var ErrWaitTimeout = fmt.Errorf("%w: no free call slot: %w", ErrUnavailable, noderelay.ErrAnswerTimeout)

// DefaultProjectPercent is the project share of a connection's window until
// SetProjectPercent changes it: one of the two call slots.
const DefaultProjectPercent = 50

// Fair shares (BRW-81): every connection's window is shared per project.
// A call waits, unsent, until the connection has a free slot and its project
// holds fewer than its share of the window (requests of the project whose
// callers wait or that the node has not yet answered, abandoned or not);
// waiting calls are admitted in queue order, skipping a call whose own project
// is at its share, and an admitted call's project goes to the back of the
// queue (admittedLocked, round robin). So one project, however many terminals
// it drives, never holds another project's slot, and a call of a project below
// its share waits for at most one admission per project queued ahead of it.
// The queue is the only per-project state: it holds callers that wait, so it
// empties when they end and nothing outlives an idle or deleted project. A
// call that finds no slot within
// its bound fails ErrWaitTimeout; only a project's own waiting calls beyond
// maxProjectWaiting are refused with ErrBusy, so no refusal depends on another
// project's calls.
//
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
// an answer is unknown or invalid.
type Broker struct {
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	closed   bool
	peers    map[string]*peer
	draining map[string][]*peer
	lost     noderelay.Lost
	count    int
	// share is the project share of each connection's window, in calls.
	share int
	// wake is closed and replaced whenever a waiting call may be admitted.
	wake chan struct{}
}

func New(ctx context.Context) *Broker {
	ctx, cancel := context.WithCancel(ctx)
	b := &Broker{ctx: ctx, cancel: cancel, peers: map[string]*peer{}, draining: map[string][]*peer{}, lost: noderelay.Lost{}, share: projectShare(DefaultProjectPercent), wake: make(chan struct{})}
	go func() { <-ctx.Done(); b.Close() }()
	return b
}

// projectShare is percent of the window, never below one call.
func projectShare(percent int) int {
	return max(1, window*percent/100)
}

// SetProjectPercent sets the project share of every connection's window, in
// percent (the control plane's stream project share): with 50, one project
// holds one of a node's two call slots; with 100, one project may hold both.
func (b *Broker) SetProjectPercent(percent int) error {
	if percent < 1 || percent > 100 {
		return errors.New("terminal relay project share requires 1 <= percent <= 100")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.share = projectShare(percent)
	b.notifyLocked()
	return nil
}

// ProjectShare is the number of a connection's call slots one project holds.
func (b *Broker) ProjectShare() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.share
}

// notifyLocked wakes every waiting call to check its admission again.
func (b *Broker) notifyLocked() {
	close(b.wake)
	b.wake = make(chan struct{})
}

// requestProject is the project a request is bound to (Validate checked it).
func requestProject(q Request) string {
	if q.PTY != nil {
		return q.PTY.Identity.ProjectID
	}
	return q.Discovery.ProjectID
}

// heldLocked counts the project's requests p carries: callers waiting for an
// answer and abandoned requests the node has not answered.
func heldLocked(p *peer, project string) int {
	n := 0
	for _, item := range p.pending {
		if requestProject(item.request) == project {
			n++
		}
	}
	for _, q := range p.retired {
		if requestProject(q) == project {
			n++
		}
	}
	return n
}

// freeLocked reports whether a call of project would be admitted on p now.
func (b *Broker) freeLocked(p *peer, project string) bool {
	return b.count < maxCalls && len(p.pending)+len(p.retired) < window && heldLocked(p, project) < b.share
}

// admitLocked reports whether w is the oldest waiting call on p that can be
// admitted now. An older call whose own project is at its share does not hold
// w back.
func (b *Broker) admitLocked(p *peer, w *waiter) bool {
	for _, v := range p.queue {
		if v == w {
			return b.freeLocked(p, w.project)
		}
		if b.freeLocked(p, v.project) {
			return false
		}
	}
	return false
}

func waitingLocked(p *peer, project string) int {
	n := 0
	for _, v := range p.queue {
		if v.project == project {
			n++
		}
	}
	return n
}

// admittedLocked removes the admitted call w from p's queue and moves the
// other waiting calls of its project behind every other project's waiting
// calls, keeping their order (round robin): a project with many waiting calls
// takes one slot per turn, and a call of another project waits for at most
// one admission per project queued ahead of it, however many calls those
// projects queue.
func (b *Broker) admittedLocked(p *peer, w *waiter) {
	others := make([]*waiter, 0, len(p.queue))
	var same []*waiter
	for _, v := range p.queue {
		switch {
		case v == w:
		case v.project == w.project:
			same = append(same, v)
		default:
			others = append(others, v)
		}
	}
	p.queue = append(others, same...)
	b.notifyLocked()
}

func (b *Broker) dequeueLocked(p *peer, w *waiter) {
	for i, v := range p.queue {
		if v == w {
			p.queue = append(p.queue[:i:i], p.queue[i+1:]...)
			break
		}
	}
	b.notifyLocked()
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
	b.notifyLocked()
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
	// Calls waiting on the replaced connection move to this one.
	b.notifyLocked()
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
			b.notifyLocked()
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
		b.notifyLocked()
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
	item := &pending{request: q, done: make(chan result, 1)}
	project := requestProject(q)
	b.mu.Lock()
	p := b.peers[node]
	if p == nil {
		reconnecting := b.lost.Recent(node) || len(b.draining[node]) > 0
		b.mu.Unlock()
		if reconnecting {
			return empty, notSent
		}
		return empty, ErrUnavailable
	}
	if b.closed || p.ctx.Err() != nil {
		b.mu.Unlock()
		return empty, notSent
	}
	if waitingLocked(p, project) >= maxProjectWaiting {
		b.mu.Unlock()
		return empty, ErrBusy
	}
	// Wait, unsent, for a call slot (fair shares above). Every retired call
	// was pending first, so the window also keeps retired within maxRetired:
	// no abandoned call is forgotten.
	w := &waiter{project: project}
	p.queue = append(p.queue, w)
	for !b.admitLocked(p, w) {
		wake, ended := b.wake, p.ctx.Done()
		b.mu.Unlock()
		var e error
		select {
		case <-wake:
		case <-ctx.Done():
			e = ErrWaitTimeout
		case <-ended:
			e = notSent
		}
		b.mu.Lock()
		if current := b.peers[node]; e != ErrWaitTimeout && !b.closed && current != nil && current != p {
			// A replacement connection became current: wait there, at the
			// back of its queue.
			b.dequeueLocked(p, w)
			p, e = current, nil
			if waitingLocked(p, project) >= maxProjectWaiting {
				b.mu.Unlock()
				return empty, ErrBusy
			}
			p.queue = append(p.queue, w)
		}
		if e == nil && (b.closed || b.peers[node] != p || p.ctx.Err() != nil) {
			e = notSent
		}
		if e != nil {
			b.dequeueLocked(p, w)
			b.mu.Unlock()
			return empty, e
		}
	}
	b.admittedLocked(p, w)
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
			b.notifyLocked()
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
	// Assigning a sequence commits the call to this connection. A draining
	// peer can finish earlier calls, but cannot take another one.
	if b.peers[node] != p || p.pending[q.ID] != item {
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
