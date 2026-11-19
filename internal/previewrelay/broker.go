package previewrelay

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"github.com/ccycv/agents-cloud/internal/noderelay"
	"github.com/coder/websocket"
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
	retired map[string]retiredCall
	order   []string
}

// retiredCall is a written call nobody waits for any more. Its timer ends the
// connection if the node has not answered it callBound after it was written.
type retiredCall struct {
	q     Request
	timer *time.Timer
}

// writeTimeout bounds one request frame write on a node connection.
const writeTimeout = 5 * time.Second

// callBound is how long a call waits for the node's answer. When it passes
// while the caller still waits, the node connection ends; a caller that gives
// up first abandons only its own call, and the connection then ends only if
// the node has still not answered that call callBound after it was written
// (the node reads requests but does not answer them). Giving up therefore
// never ends the connection sooner than waiting would. Tests shorten it.
var callBound = 8 * time.Second

// maxRetired bounds the unanswered abandoned calls a connection remembers,
// four times its pending limit. Beyond it the oldest is forgotten, and its
// answer then ends the connection, as any unknown answer does.
const maxRetired = 16

// retire records an abandoned call written at sent; the caller holds p.mu.
// Calls whose late answer already arrived leave order here, so only
// unanswered calls count toward the bound.
func (p *peer) retire(q Request, sent time.Time) {
	live := p.order[:0]
	for _, id := range p.order {
		if _, ok := p.retired[id]; ok {
			live = append(live, id)
		}
	}
	id := q.ID
	p.retired[id] = retiredCall{q: q, timer: time.AfterFunc(time.Until(sent.Add(callBound)), func() { p.expire(id) })}
	p.order = append(live, id)
	if len(p.order) > maxRetired {
		p.forget(p.order[0])
		p.order = p.order[1:]
	}
}

// forget drops a retired call; the caller holds p.mu.
func (p *peer) forget(id string) {
	if r, ok := p.retired[id]; ok {
		r.timer.Stop()
		delete(p.retired, id)
	}
}

// expire ends the connection when an abandoned call is still unanswered at
// its callBound.
func (p *peer) expire(id string) {
	p.mu.Lock()
	_, unanswered := p.retired[id]
	p.mu.Unlock()
	if unanswered {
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
type Broker struct {
	mu       sync.Mutex
	ctx      context.Context
	peers    map[string]*peer
	draining map[string][]*peer
	owners   map[string]*peer
	lost     noderelay.Lost
	data     map[string]*Data
	slots    chan struct{}
}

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

func New(ctx context.Context) *Broker {
	return &Broker{ctx: ctx, peers: map[string]*peer{}, draining: map[string][]*peer{}, owners: map[string]*peer{}, lost: noderelay.Lost{}, data: map[string]*Data{}, slots: make(chan struct{}, 16)}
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
	p := &peer{ctx: ctx, conn: c, leaf: leaf, cancel: cancel, done: make(chan struct{}), pending: map[string]pending{}, retired: map[string]retiredCall{}}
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
		} else if late, known := p.retired[r.ID]; known {
			// A late answer to an abandoned call is validated like any
			// other, then dropped (entry.done is nil).
			p.forget(r.ID)
			entry, ok = pending{q: late.q}, true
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

// Call returns noderelay.ErrReconnecting when the selected connection ends
// before answering, and ErrUnavailable when the node has no connection.
func (b *Broker) Call(ctx context.Context, node string, q Request) (Response, *x509.Certificate, error) {
	select {
	case b.slots <- struct{}{}:
		defer func() { <-b.slots }()
	default:
		return Response{}, nil, ErrUnavailable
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
	if o := b.owners[key]; key != "" && q.Open == nil && o != nil {
		p = o
	}
	reconnecting := p == nil && (b.lost.Recent(node) || len(b.draining[node]) > 0)
	b.mu.Unlock()
	if reconnecting {
		return Response{}, nil, noderelay.ErrReconnecting
	}
	if p == nil {
		return Response{}, nil, ErrUnavailable
	}
	q.ID = random(16)
	p.mu.Lock()
	if len(p.pending) >= 4 {
		p.mu.Unlock()
		return Response{}, nil, ErrUnavailable
	}
	// The sequence is committed only when the request is written: the node
	// requires consecutive sequences, so a request that is never sent must
	// not consume one.
	q.Sequence = p.sequence + 1
	if target, _, e := q.Binding(); e != nil || (q.Close == "" && target != node) {
		p.mu.Unlock()
		return Response{}, nil, ErrUnavailable
	}
	if ctx.Err() != nil {
		p.mu.Unlock()
		return Response{}, nil, ErrUnavailable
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
	sent := time.Now()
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
			p.retire(q, sent)
		}
		p.mu.Unlock()
		if waiting {
			if parent.Err() == nil {
				// The node did not answer within the broker's own bound
				// while the caller still waited: end the connection.
				p.cancel()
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
	if key != "" {
		b.mu.Lock()
		b.ownLocked(node, key, p, q, r.OK)
		b.mu.Unlock()
	}
	if !r.OK {
		return r, p.leaf, ErrUnavailable
	}
	return r, p.leaf, nil
}
func (b *Broker) Prepare(ctx context.Context, node, attachment, hash string) (string, *Data, func(), error) {
	if ctx.Err() != nil || node == "" || !hex32.MatchString(attachment) || !hex64.MatchString(hash) {
		return "", nil, nil, ErrUnavailable
	}
	nonce := random(32)
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.data) >= 8 || nonce == "" {
		return "", nil, nil, ErrUnavailable
	}
	pairCtx, pairCancel := context.WithCancel(ctx)
	ready := make(chan net.Conn, 1)
	d := &Data{Node: node, Attachment: attachment, SHA: hash, Context: pairCtx, Ready: ready, ready: ready, cancel: pairCancel}
	b.data[nonce] = d
	cleanup := func() {
		b.mu.Lock()
		delete(b.data, nonce)
		b.mu.Unlock()
		d.close()
	}
	return nonce, d, cleanup, nil
}
func (b *Broker) Consume(node string, h DataHello) (*Data, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	d := b.data[h.Nonce]
	if d == nil || d.Node != node || d.Attachment != h.AttachmentID || d.SHA != h.RequestSHA256 || d.Context.Err() != nil {
		return nil, ErrUnavailable
	}
	delete(b.data, h.Nonce)
	return d, nil
}
