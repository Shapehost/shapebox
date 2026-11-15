package filestreamrelay

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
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
	conn     *websocket.Conn
	leaf     *x509.Certificate
	cancel   context.CancelFunc
	mu       sync.Mutex
	sequence uint64
	pending  map[string]pending
}
type Data struct {
	Node, Attachment, SHA string
	Context               context.Context
	Ready                 chan net.Conn
}
type Broker struct {
	mu    sync.Mutex
	ctx   context.Context
	peers map[string]*peer
	data  map[string]*Data
	slots chan struct{}
}

func New(ctx context.Context) *Broker {
	return &Broker{ctx: ctx, peers: map[string]*peer{}, data: map[string]*Data{}, slots: make(chan struct{}, 16)}
}
func random(n int) string {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		return ""
	}
	return hex.EncodeToString(b)
}
func (b *Broker) ServeNode(ctx context.Context, node string, leaf *x509.Certificate, c *websocket.Conn, validate func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(b.ctx, cancel)
	defer stop()
	stop = context.AfterFunc(ctx, func() { c.CloseNow() })
	defer stop()
	p := &peer{conn: c, leaf: leaf, cancel: cancel, pending: map[string]pending{}}
	b.mu.Lock()
	old := b.peers[node]
	if old == nil && len(b.peers) >= 64 {
		b.mu.Unlock()
		return ErrUnavailable
	}
	b.peers[node] = p
	b.mu.Unlock()
	if old != nil {
		old.cancel()
	}
	defer func() {
		b.mu.Lock()
		if b.peers[node] == p {
			delete(b.peers, node)
		}
		b.mu.Unlock()
		c.CloseNow()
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
		}
		p.mu.Unlock()
		if !ok {
			return ErrUnavailable
		}
		_, hash, e := entry.q.Binding()
		if e != nil || r.RequestSHA256 != hash {
			return ErrUnavailable
		}
		if r.OK && entry.q.Discovery != nil && (r.Discovery == nil || !r.Discovery.ValidFor(*entry.q.Discovery)) {
			return ErrUnavailable
		}
		if r.OK && entry.q.WarmCleanup != nil && (r.Status == nil || !r.Status.ValidFor(entry.q.WarmCleanup.Cleanup.Command)) {
			return ErrUnavailable
		}
		if r.OK && entry.q.Operation != nil && (r.Status == nil || !r.Status.ValidFor(entry.q.Operation.Command)) {
			return ErrUnavailable
		}
		entry.done <- r
	}
}
func (b *Broker) Call(ctx context.Context, node string, q Request) (Response, *x509.Certificate, error) {
	select {
	case b.slots <- struct{}{}:
		defer func() { <-b.slots }()
	default:
		return Response{}, nil, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	b.mu.Lock()
	p := b.peers[node]
	b.mu.Unlock()
	if p == nil {
		return Response{}, nil, ErrUnavailable
	}
	q.ID = random(16)
	p.mu.Lock()
	if len(p.pending) >= 4 {
		p.mu.Unlock()
		return Response{}, nil, ErrUnavailable
	}
	p.sequence++
	q.Sequence = p.sequence
	if _, _, e := q.Binding(); e != nil {
		p.mu.Unlock()
		return Response{}, nil, e
	}
	done := make(chan Response, 1)
	p.pending[q.ID] = pending{q, done}
	e := WriteJSON(ctx, p.conn, q)
	p.mu.Unlock()
	if e != nil {
		p.cancel()
		return Response{}, nil, ErrUnavailable
	}
	select {
	case r := <-done:
		if !r.OK {
			return r, p.leaf, ErrUnavailable
		}
		return r, p.leaf, nil
	case <-ctx.Done():
		p.cancel()
		return Response{}, nil, ErrUnavailable
	}
}
func (b *Broker) Prepare(ctx context.Context, node, attachment, hash string) (string, *Data, func(), error) {
	nonce := random(32)
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.data) >= 8 || nonce == "" {
		return "", nil, nil, ErrUnavailable
	}
	d := &Data{node, attachment, hash, ctx, make(chan net.Conn, 1)}
	b.data[nonce] = d
	cleanup := func() {
		b.mu.Lock()
		delete(b.data, nonce)
		b.mu.Unlock()
		select {
		case c := <-d.Ready:
			c.Close()
		default:
		}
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
