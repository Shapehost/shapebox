package terminalrelay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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
}
type peer struct {
	writeGate chan struct{}
	sequence  uint64
	conn      *websocket.Conn
	ctx       context.Context
	cancel    context.CancelFunc
	validate  func(context.Context) error
	pending   map[string]*pending
	retired   map[string]bool
	order     []string
}
type Broker struct {
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
	closed bool
	peers  map[string]*peer
	count  int
}

func New(ctx context.Context) *Broker {
	ctx, cancel := context.WithCancel(ctx)
	b := &Broker{ctx: ctx, cancel: cancel, peers: map[string]*peer{}}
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
	b.peers = map[string]*peer{}
	b.mu.Unlock()
	for _, p := range peers {
		p.cancel()
		p.conn.CloseNow()
	}
}
func (b *Broker) failLocked(p *peer) {
	for id, item := range p.pending {
		delete(p.pending, id)
		b.count--
		item.done <- result{err: ErrUnknown}
	}
}
func (b *Broker) remove(node string, p *peer) {
	b.mu.Lock()
	if b.peers[node] == p {
		delete(b.peers, node)
	}
	b.failLocked(p)
	b.mu.Unlock()
	p.cancel()
	p.conn.CloseNow()
}
func (p *peer) retire(id string) {
	p.retired[id] = true
	p.order = append(p.order, id)
	if len(p.order) > 256 {
		delete(p.retired, p.order[0])
		p.order = p.order[1:]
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
	p := &peer{writeGate: make(chan struct{}, 1), conn: c, ctx: life, cancel: cancel, validate: fn, pending: map[string]*pending{}, retired: map[string]bool{}}
	b.mu.Lock()
	old := b.peers[node]
	if b.closed || (old == nil && len(b.peers) >= 64) {
		b.mu.Unlock()
		cancel()
		c.CloseNow()
		return ErrBusy
	}
	if old != nil {
		b.failLocked(old)
	}
	b.peers[node] = p
	b.mu.Unlock()
	if old != nil {
		old.cancel()
		old.conn.CloseNow()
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
		if b.peers[node] != p {
			b.mu.Unlock()
			return ErrUnavailable
		}
		item := p.pending[r.ID]
		if item == nil {
			known := p.retired[r.ID]
			b.mu.Unlock()
			if known {
				continue
			}
			return ErrInvalid
		}
		if r.ValidateFor(item.request) != nil {
			b.mu.Unlock()
			return ErrInvalid
		}
		delete(p.pending, r.ID)
		b.count--
		p.retire(r.ID)
		item.done <- result{response: r}
		b.mu.Unlock()
	}
}
func (b *Broker) Call(ctx context.Context, node string, q Request) (Response, error) {
	var empty Response
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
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
	b.mu.Lock()
	p := b.peers[node]
	b.mu.Unlock()
	if p == nil {
		return empty, ErrUnavailable
	}
	item := &pending{request: q, done: make(chan result, 1)}
	b.mu.Lock()
	if b.closed || b.peers[node] != p || p.ctx.Err() != nil {
		b.mu.Unlock()
		return empty, ErrUnavailable
	}
	if b.count >= 64 || len(p.pending) >= 2 {
		b.mu.Unlock()
		return empty, ErrBusy
	}
	p.pending[q.ID] = item
	b.count++
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		if p.pending[q.ID] == item {
			delete(p.pending, q.ID)
			b.count--
			p.retire(q.ID)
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
		return empty, ErrUnavailable
	}
	if ctx.Err() != nil || p.ctx.Err() != nil {
		<-p.writeGate
		return empty, ErrUnavailable
	}
	if p.sequence == ^uint64(0) {
		<-p.writeGate
		b.remove(node, p)
		return empty, ErrUnavailable
	}
	b.mu.Lock()
	if b.peers[node] != p || p.pending[q.ID] != item {
		b.mu.Unlock()
		<-p.writeGate
		return empty, ErrUnavailable
	}
	p.sequence++
	q.Sequence = p.sequence
	item.request = q
	b.mu.Unlock()
	writeCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	e = WriteRequest(writeCtx, p.conn, q)
	stop()
	<-p.writeGate
	if e != nil {
		b.remove(node, p)
		return empty, ErrUnknown
	}

	select {
	case <-ctx.Done():
		return empty, ErrUnknown
	case <-p.ctx.Done():
		return empty, ErrUnknown
	case got := <-item.done:
		return got.response, got.err
	}
}
