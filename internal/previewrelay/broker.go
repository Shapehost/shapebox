package previewrelay

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
	"net"
	"sync"
	"time"
)

type pending struct {
	q    Request
	done chan Response
}
type peer struct {
	// ctx is the connection's own lifetime: it ends when ServeNode returns.
	ctx      context.Context
	conn     *websocket.Conn
	leaf     *x509.Certificate
	cancel   context.CancelFunc
	done     chan struct{}
	drain    *time.Timer
	mu       sync.Mutex
	sequence uint64
	pending  map[string]pending
	// retired holds calls whose callers stopped waiting after their request
	// was written, so a late answer is checked and dropped instead of ending
	// the connection. order bounds it to maxRetired, oldest first.
	retired map[string]Request
	order   []string
	// head is the sequence of the oldest written request the node has not
	// answered, whether its caller waits or gave up (0: none); headTimer
	// enforces answerBound on it.
	head      uint64
	headTimer *time.Timer
}

// writeTimeout bounds one request frame write on a node connection.
const writeTimeout = 5 * time.Second

// callBound is how long a call waits for the node's answer, counted from
// the start of the call. When it passes while the caller still waits, the
// caller gets noderelay.ErrAnswerTimeout and abandons only its own call,
// exactly as a caller that gives up does: the pending entry is retired once,
// its late answer is validated and dropped, and the connection keeps serving
// every other request and stream of the node. The bound counts from the call's
// start, not from when the node could start the request (it reads requests in
// order, runs a few at a time, and an abandoned request keeps its slot until
// the node finishes it), so on a slow but live node a queued call can pass it;
// that must not end the node's other streams. Only answerBound, counted from
// when the request became the oldest unanswered one, ends the connection.
// Tests shorten it.
var callBound = 8 * time.Second

// NodeCallBound and NodeWriteBound are the node's own limits (nodeclient
// preview_relay.go): it ends the work for each request NodeCallBound after it
// starts the request, and gives up writing the answer after NodeWriteBound.
const (
	NodeCallBound  = 8 * time.Second
	NodeWriteBound = 4 * time.Second
)

// answerMargin covers transit and scheduling around the node's limits.
const answerMargin = 3 * time.Second

// answerBound is the connection's liveness rule: the oldest written request
// still unanswered answerBound after it became the oldest ends the connection,
// whether its caller still waits or gave up. The node reads requests in order
// and runs a few at a time, so a request can wait on the node behind earlier
// ones; its clock therefore starts only once every earlier request was
// answered, when the node has a free slot and starts it. A live node then
// answers within NodeCallBound+NodeWriteBound, so a cancelled caller never
// ends the connection of a live node, however slow its helper or long its
// queue; a node that reads requests but never answers them is reconnected.
// Tests shorten it.
var answerBound = NodeCallBound + NodeWriteBound + answerMargin

// maxRetired bounds the unanswered requests a connection carries, whether
// their callers wait or gave up (four times its pending limit). Call refuses a
// new request with noderelay.ErrAnswerBacklog, without writing it, while the
// connection carries maxRetired, so an abandoned call is never forgotten and
// its late answer never ends the connection as unknown. retire still forgets
// the oldest beyond the bound as a last resort; Call's refusal makes that
// unreachable.
const maxRetired = 16

// retire records an abandoned call; the caller holds p.mu. Calls whose late
// answer already arrived leave order here, so only unanswered calls count
// toward the bound.
func (p *peer) retire(q Request) {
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
	p.watchHead()
}

// watchHead restarts the answerBound clock when the oldest unanswered written
// request changes; the caller holds p.mu. Every pending entry was written:
// Call adds it and writes it under p.mu.
func (p *peer) watchHead() {
	var oldest uint64
	for _, e := range p.pending {
		if oldest == 0 || e.q.Sequence < oldest {
			oldest = e.q.Sequence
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
		p.headTimer = time.AfterFunc(answerBound, func() { p.expire(oldest) })
	}
}

// expire ends the connection when request head is still the oldest
// unanswered one answerBound after it became the oldest.
func (p *peer) expire(head uint64) {
	p.mu.Lock()
	due := p.head == head
	p.mu.Unlock()
	if due {
		p.cancel()
	}
}

type Data struct {
	Node, Attachment, SHA string
	Context               context.Context
	Ready                 <-chan net.Conn
	ready                 chan net.Conn
	mu                    sync.Mutex
	closed                bool
	delivered             bool
	cancel                context.CancelFunc
	// release returns the pending-pairing reservation (idempotent). It runs
	// when the node's data hello consumes the nonce or at cleanup.
	release func()
}

// Deliver transfers ownership only once and cannot outlive pairing cleanup.
func (d *Data) Deliver(c net.Conn) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c == nil || d.closed || d.delivered || d.Context.Err() != nil {
		if c != nil {
			c.Close()
		}
		return ErrUnavailable
	}
	d.delivered = true
	d.ready <- c
	return nil
}
func (d *Data) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	d.cancel()
	select {
	case c := <-d.Ready:
		c.Close()
	default:
	}
}

// Broker routes node requests to the node's current control connection. A
// replacement connection (the node's make-before-break redial after
// certificate rotation) becomes current at once; the replaced connection keeps
// draining the requests and streams it already carries, bounded by
// noderelay.DrainBound and its own periodic identity check. Follow-up requests
// for an open stream go to the connection that opened it.
//
// Liveness: a caller that gives up, or still waits when callBound passes
// (noderelay.ErrAnswerTimeout), abandons only its own call; its late answer
// is validated and dropped. The connection ends when the oldest written
// request is still unanswered answerBound after it became the oldest (the node
// reads requests but does not answer them), when an answer is unknown or
// invalid, or when a request frame cannot be written. While it carries
// maxRetired unanswered requests, new calls are refused with
// noderelay.ErrAnswerBacklog instead.
type Broker struct {
	mu       sync.Mutex
	ctx      context.Context
	peers    map[string]*peer
	draining map[string][]*peer
	owners   map[string]*peer
	lost     noderelay.Lost
	data     map[string]*Data
	slots    chan struct{}
	// pairs bounds pending data pairings (Reserve to Consume or cleanup)
	// globally and per user and project; opens holds, per node, the project
	// shares of that node connection's NodeCalls in-flight calls taken by
	// pending opens, at most NodeOpens in all (SEC-60). A node's pool
	// exists only while it holds a
	// reservation, so at most PendingCapacity pools exist.
	pairs  *streamlimit.Pool
	opens  map[string]*streamlimit.Pool
	shares streamlimit.Shares
}

// NodeCalls bounds the calls in flight on one node connection; the node
// serves the same number concurrently (nodeclient). An open holds its call
// until the node paired the data connection or gave up (up to
// NodeCallBound), so pending opens take at most a project share of them: one
// project whose guest never accepts the port cannot refuse other projects'
// calls on a shared node (SEC-60).
const NodeCalls = 4

// NodeOpens bounds the opens pending on one node connection, whatever their
// projects: one of its NodeCalls in-flight calls always stays free, so
// pending opens (of any number of projects whose guests never accept the
// port) never refuse the renewals and closes of streams already open on that
// node. A refused renewal ends its stream.
const NodeOpens = NodeCalls - 1

// CallSlots bounds the calls one broker has in flight on all node
// connections together.
const CallSlots = 16

// PendingCapacity bounds the data pairings one broker keeps pending, from
// Reserve until the node's data hello consumes the nonce or the caller cleans
// up. Every pending pairing holds one of the CallSlots for its open, so the
// table is half of them: the other half stays free for the renewals and
// closes of open streams on every node, however many tenants stall their
// opens. It is shared per user and per project (the stream shares): with the
// default shares one user holds at most 2 and one project at most 4 pending
// pairings, so a tenant whose guest never accepts the opened port cannot take
// the table from other tenants (SEC-60).
const PendingCapacity = CallSlots / 2

const maxOwners = 1024

// Live reports whether node has a current connection and how many replaced
// connections are still draining.
func (b *Broker) Live(node string) (bool, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.peers[node] != nil, len(b.draining[node])
}

// ownLocked records which connection opened a stream, or forgets it on close.
// A connection whose ServeNode already ended has had its owner entries
// removed; recording it again (its Open response was read just before it
// ended) would keep the dead connection reachable and send the stream's
// renewals and close to it, so only a current or draining connection is
// recorded.
func (b *Broker) ownLocked(node, key string, p *peer, q Request, ok bool) {
	switch {
	case q.Open != nil && ok && len(b.owners) < maxOwners && b.liveLocked(node, p):
		b.owners[key] = p
	case q.Close != "" && b.owners[key] == p:
		delete(b.owners, key)
	}
}

// liveLocked reports whether p is node's current or a draining connection.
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

// owned names the attachment whose node-side stream a request addresses.
func owned(q Request) string {
	switch {
	case q.Open != nil:
		return q.Open.Identity.AttachmentID
	case q.Renew != nil:
		return q.Renew.Identity.AttachmentID
	case q.Close != "":
		return q.Close
	}
	return ""
}

// New is NewShared with the default stream shares.
func New(ctx context.Context) *Broker { return NewShared(ctx, streamlimit.DefaultShares()) }

// NewShared returns a broker whose pending data pairings are shared per user
// and per project by shares. It panics on invalid shares (validated at
// configuration load).
func NewShared(ctx context.Context, shares streamlimit.Shares) *Broker {
	return &Broker{ctx: ctx, peers: map[string]*peer{}, draining: map[string][]*peer{}, owners: map[string]*peer{}, lost: noderelay.Lost{}, data: map[string]*Data{}, slots: make(chan struct{}, CallSlots), pairs: streamlimit.New(PendingCapacity, shares), opens: map[string]*streamlimit.Pool{}, shares: shares}
}
func random(n int) string {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		return ""
	}
	return hex.EncodeToString(b)
}
func (b *Broker) ServeNode(ctx context.Context, node string, leaf *x509.Certificate, c *websocket.Conn, validate func(context.Context) error) error {
	if node == "" || leaf == nil || validate == nil {
		return ErrUnavailable
	}
	check, end := context.WithTimeout(ctx, 4*time.Second)
	err := validate(check)
	end()
	if err != nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(b.ctx, cancel)
	defer stop()
	stop = context.AfterFunc(ctx, func() { c.CloseNow() })
	defer stop()
	p := &peer{ctx: ctx, conn: c, leaf: leaf, cancel: cancel, done: make(chan struct{}), pending: map[string]pending{}, retired: map[string]Request{}}
	b.mu.Lock()
	old := b.peers[node]
	if old == nil && len(b.peers) >= 64 {
		b.mu.Unlock()
		return ErrUnavailable
	}
	b.peers[node] = p
	delete(b.lost, node)
	var evict *peer
	if old != nil {
		queue := append(b.draining[node], old)
		if len(queue) > noderelay.MaxDraining {
			evict, queue = queue[0], queue[1:]
		}
		b.draining[node] = queue
		old.drain = time.AfterFunc(noderelay.DrainBound, old.cancel)
	}
	b.mu.Unlock()
	if evict != nil {
		evict.cancel()
	}
	defer func() {
		b.mu.Lock()
		if b.peers[node] == p {
			delete(b.peers, node)
			b.lost.Mark(node)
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
		for k, o := range b.owners {
			if o == p {
				delete(b.owners, k)
			}
		}
		if p.drain != nil {
			p.drain.Stop()
		}
		b.mu.Unlock()
		p.mu.Lock()
		if p.headTimer != nil {
			p.headTimer.Stop()
		}
		p.head = 0
		p.mu.Unlock()
		c.CloseNow()
		// Responses already read were delivered above; every other waiter
		// fails now instead of at its deadline.
		close(p.done)
	}()
	checked := make(chan struct{})
	go func() {
		defer close(checked)
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				check, end := context.WithTimeout(ctx, 4*time.Second)
				e := validate(check)
				end()
				if e != nil {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-checked }()
	for {
		var r Response
		if ReadJSON(ctx, c, &r) != nil {
			return ErrUnavailable
		}
		p.mu.Lock()
		entry, ok := p.pending[r.ID]
		if ok {
			delete(p.pending, r.ID)
		} else if q, late := p.retired[r.ID]; late {
			// A late answer to an abandoned call is validated like any
			// other, then dropped (entry.done is nil).
			delete(p.retired, r.ID)
			entry, ok = pending{q: q}, true
		}
		if ok {
			p.watchHead()
		}
		p.mu.Unlock()
		if !ok {
			return ErrUnavailable
		}
		_, hash, e := entry.q.Binding()
		if e != nil || r.RequestSHA256 != hash {
			return ErrUnavailable
		}
		if entry.q.Discovery == nil && r.Discovery != nil {
			return ErrUnavailable
		}
		if r.OK && entry.q.Discovery != nil && (r.Discovery == nil || !r.Discovery.ValidFor(*entry.q.Discovery)) {
			return ErrUnavailable
		}
		if entry.done != nil {
			entry.done <- r
		}
	}
}

// unsentError marks a Call refusal decided before the request frame was
// written: the node never received the request, so nothing it grants exists
// on the node. It unwraps to the refusal's own error.
type unsentError struct{ err error }

func (e unsentError) Error() string { return e.err.Error() }
func (e unsentError) Unwrap() error { return e.err }
func unsent(err error) error        { return unsentError{err} }

// Unsent reports whether err is a Call refusal that never wrote the request
// to any node connection. A failed or partial write is not unsent.
func Unsent(err error) bool {
	var u unsentError
	return errors.As(err, &u)
}

// Call returns noderelay.ErrReconnecting when the selected connection ends
// before answering, noderelay.ErrAnswerTimeout when the node did not answer
// within callBound while the caller waited (only this call fails; the
// connection stays up), noderelay.ErrAnswerBacklog (unsent) while the
// connection carries maxRetired unanswered requests, and ErrUnavailable when
// the node has no connection.
func (b *Broker) Call(ctx context.Context, node string, q Request) (Response, *x509.Certificate, error) {
	return b.call(ctx, node, q, nil)
}

// CloseOwned requires acknowledgement from the connection that answered Open.
// A replacement may acknowledge an unknown attachment while its original
// stream is still draining. Without an owner, leave the lease to expire.
func (b *Broker) CloseOwned(ctx context.Context, node, attachment string) error {
	// Consume the terminal attempt before capacity checks. There is no
	// retry after the gateway joins its workers, even on an unsent call.
	key := node + "/" + attachment
	b.mu.Lock()
	owner := b.owners[key]
	delete(b.owners, key)
	b.mu.Unlock()
	if owner == nil {
		return unsent(ErrUnavailable)
	}
	_, _, err := b.call(ctx, node, Request{Close: attachment}, owner)
	return err
}

func (b *Broker) call(ctx context.Context, node string, q Request, closing *peer) (Response, *x509.Certificate, error) {
	select {
	case b.slots <- struct{}{}:
		defer func() { <-b.slots }()
	default:
		return Response{}, nil, unsent(ErrUnavailable)
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, callBound)
	defer cancel()
	key := ""
	if id := owned(q); id != "" {
		key = node + "/" + id
	}
	b.mu.Lock()
	p := b.peers[node]
	if closing != nil {
		p = closing
	} else if o := b.owners[key]; key != "" && q.Open == nil && o != nil {
		p = o
	}
	reconnecting := p == nil && (b.lost.Recent(node) || len(b.draining[node]) > 0)
	b.mu.Unlock()
	if reconnecting {
		return Response{}, nil, unsent(noderelay.ErrReconnecting)
	}
	if p == nil {
		return Response{}, nil, unsent(ErrUnavailable)
	}
	q.ID = random(16)
	p.mu.Lock()
	if len(p.pending) >= NodeCalls {
		p.mu.Unlock()
		return Response{}, nil, unsent(ErrUnavailable)
	}
	// Every retired call was pending first, so admitting only below the
	// bound keeps retired within it: no abandoned call is forgotten.
	if len(p.pending)+len(p.retired) >= maxRetired {
		p.mu.Unlock()
		return Response{}, nil, unsent(noderelay.ErrAnswerBacklog)
	}
	// The sequence is committed only when the request is written: the node
	// requires consecutive sequences, so a request that is never sent must
	// not consume one.
	q.Sequence = p.sequence + 1
	if target, _, e := q.Binding(); e != nil || (q.Close == "" && target != node) {
		p.mu.Unlock()
		return Response{}, nil, unsent(ErrUnavailable)
	}
	if ctx.Err() != nil {
		p.mu.Unlock()
		return Response{}, nil, unsent(ErrUnavailable)
	}
	p.sequence = q.Sequence
	done := make(chan Response, 1)
	p.pending[q.ID] = pending{q, done}
	// The connection is shared by every request to the node, and
	// coder/websocket closes it when the write context ends mid-write, so the
	// frame is written under the connection's own context and a fixed bound,
	// never the caller's: a caller that gives up must not close the
	// connection under other callers.
	write, endWrite := context.WithTimeout(p.ctx, writeTimeout)
	e := WriteJSON(write, p.conn, q)
	endWrite()
	if e == nil {
		p.watchHead()
	}
	p.mu.Unlock()
	if e != nil {
		p.cancel()
		return Response{}, nil, noderelay.ErrReconnecting
	}
	var r Response
	select {
	case r = <-done:
	case <-p.done:
		select {
		case r = <-done:
		default:
			return Response{}, nil, noderelay.ErrReconnecting
		}
	case <-ctx.Done():
		// Only this call is abandoned: its pending entry is forgotten once
		// (the reader may have taken it first) and a late answer is dropped.
		p.mu.Lock()
		_, waiting := p.pending[q.ID]
		if waiting {
			delete(p.pending, q.ID)
			p.retire(q)
		}
		p.mu.Unlock()
		if waiting {
			if parent.Err() == nil {
				// The node did not answer within the broker's own bound
				// while the caller still waited. Only this call fails,
				// typed and retryable; the connection's liveness is
				// answerBound's alone (retire re-armed it above).
				return Response{}, nil, noderelay.ErrAnswerTimeout
			}
			return Response{}, nil, ErrUnavailable
		}
		// The reader already took the answer: it is delivered, or the
		// connection ends because the answer was invalid.
		select {
		case r = <-done:
		case <-p.done:
			select {
			case r = <-done:
			default:
				return Response{}, nil, noderelay.ErrReconnecting
			}
		}
	}
	if key != "" && closing == nil {
		b.mu.Lock()
		b.ownLocked(node, key, p, q, r.OK)
		b.mu.Unlock()
	}
	if !r.OK {
		return r, p.leaf, ErrUnavailable
	}
	return r, p.leaf, nil
}

// Pairing is one reserved pending data pairing of an authenticated owner. It
// is taken before the caller creates any durable state for the stream (the
// preview gateway takes it inside the attach transaction, before the
// attachment row is inserted), so a full table refuses without leaving a row
// behind (SEC-60). Prepare uses it once; Release returns it if it was never
// prepared. Both are safe to call in any order and more than once.
type Pairing struct {
	b       *Broker
	node    string
	release func()
	mu      sync.Mutex
	used    bool
}

// Reserve takes one pending-pairing slot for an open to node by user and
// project, or reports the bound that refused it: the process table (global,
// project, then user) and the node's project share of its in-flight calls
// (project, then NodeOpens). Callers pass authenticated identifiers only; a
// reservation for an empty node is never prepared.
func (b *Broker) Reserve(node, user, project string) (*Pairing, streamlimit.Scope, bool) {
	pending, scope, ok := b.pairs.Acquire(user, project)
	if !ok {
		return nil, scope, false
	}
	b.mu.Lock()
	pool := b.opens[node]
	if pool == nil {
		pool = streamlimit.New(NodeCalls, b.shares)
		b.opens[node] = pool
	}
	// The project share is checked first (of NodeCalls, so a project's
	// refusal depends on its own opens only), then NodeOpens: one call of
	// the connection stays free for renewals and closes.
	open, scope, ok := pool.AcquireProject(project)
	if ok {
		if n, _, _ := pool.InUse(); n > NodeOpens {
			open()
			open, scope, ok = nil, streamlimit.ScopeGlobal, false
		}
	}
	if !ok {
		b.dropIdleLocked(node, pool)
	}
	b.mu.Unlock()
	if !ok {
		pending()
		return nil, scope, false
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			b.mu.Lock()
			open()
			b.dropIdleLocked(node, pool)
			b.mu.Unlock()
			pending()
		})
	}
	return &Pairing{b: b, node: node, release: release}, "", true
}

// dropIdleLocked forgets node's open pool once it holds nothing.
func (b *Broker) dropIdleLocked(node string, pool *streamlimit.Pool) {
	if n, _, _ := pool.InUse(); n == 0 && b.opens[node] == pool {
		delete(b.opens, node)
	}
}

// Release returns a reservation that was never prepared. After Prepare the
// reservation belongs to the pairing's cleanup and the data hello.
func (p *Pairing) Release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.used {
		p.used = true
		p.release()
	}
}

// Prepare registers the reserved pairing for its node, one attachment and
// request hash. It never refuses for capacity. A refusal (another node,
// invalid input, a cancelled context, a second use) returns the reservation.
func (p *Pairing) Prepare(ctx context.Context, node, attachment, hash string) (string, *Data, func(), error) {
	p.mu.Lock()
	used := p.used
	p.used = true
	p.mu.Unlock()
	if used {
		return "", nil, nil, ErrUnavailable
	}
	b := p.b
	nonce := random(32)
	if ctx.Err() != nil || node == "" || node != p.node || !hex32.MatchString(attachment) || !hex64.MatchString(hash) || nonce == "" {
		p.release()
		return "", nil, nil, ErrUnavailable
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	pairCtx, pairCancel := context.WithCancel(ctx)
	ready := make(chan net.Conn, 1)
	d := &Data{Node: node, Attachment: attachment, SHA: hash, Context: pairCtx, Ready: ready, ready: ready, cancel: pairCancel, release: p.release}
	b.data[nonce] = d
	cleanup := func() {
		b.mu.Lock()
		delete(b.data, nonce)
		b.mu.Unlock()
		d.close()
		d.release()
	}
	return nonce, d, cleanup, nil
}

// Pending reports the reserved pending data pairings (tests and diagnostics).
func (b *Broker) Pending() int {
	n, _, _ := b.pairs.InUse()
	return n
}

func (b *Broker) Consume(node string, h DataHello) (*Data, error) {
	b.mu.Lock()
	d := b.data[h.Nonce]
	if d == nil || d.Node != node || d.Attachment != h.AttachmentID || d.SHA != h.RequestSHA256 || d.Context.Err() != nil {
		b.mu.Unlock()
		return nil, ErrUnavailable
	}
	delete(b.data, h.Nonce)
	b.mu.Unlock()
	// The pairing is no longer pending: its connection now counts toward
	// the data pool (DataCapacity) instead. The release takes b.mu itself.
	d.release()
	return d, nil
}
