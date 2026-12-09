// Package guestpreviewbridge owns bounded guest preview streams. It exposes no
// listener: a future adapter must enforce host CID 2 and host authority first.
// Guest-side leases bound cleanup only; the gateway remains the HTTP/application and
// signed-authority enforcement boundary.
package guestpreviewbridge

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

var ErrBusy = errors.New("preview stream busy")
var ErrUnavailable = errors.New("preview stream unavailable")

// MaxStreams bounds parallel browser assets independently from control traffic.
const MaxStreams = 4

// MaxSessionBytes is the combined upstream and downstream byte budget.
const MaxSessionBytes int64 = 64 << 20
const maxAttachments = 1024

type EpochProvider func(context.Context) (guestpreview.Epochs, error)
type stream struct {
	identity       guestpreview.Identity
	deadline, hard time.Time
	sourceExpiry   time.Time
	client, server net.Conn
	done           chan struct{}
	cancel         context.CancelFunc
}
type Bridge struct {
	mu     sync.Mutex
	ctx    context.Context
	epochs EpochProvider
	ports  map[uint16]bool
	dial   func(context.Context, uint16) (net.Conn, error)
	active map[string]*stream
	seen   map[string]bool
	closed bool
}

// New requires epochs read from the actual boot and preview supervisor. It
// neither invents guest preview epochs nor trusts discovery request epoch values.
func New(ctx context.Context, epochs EpochProvider, ports []uint16) (*Bridge, error) {
	if ctx == nil || epochs == nil || len(ports) == 0 || len(ports) > 8 {
		return nil, guestpreview.ErrInvalid
	}
	allowed := map[uint16]bool{}
	for _, port := range ports {
		if port == 0 || allowed[port] {
			return nil, guestpreview.ErrInvalid
		}
		allowed[port] = true
	}
	current, e := epochs(ctx)
	if e != nil || current.Validate() != nil {
		return nil, ErrUnavailable
	}
	return &Bridge{ctx: ctx, epochs: epochs, seen: map[string]bool{}, active: map[string]*stream{}, ports: allowed, dial: func(ctx context.Context, port uint16) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	}}, nil
}
func (b *Bridge) Discover(ctx context.Context, d guestpreview.Discovery) (guestpreview.DiscoveryResult, error) {
	var out guestpreview.DiscoveryResult
	if ctx == nil {
		return out, guestpreview.ErrInvalid
	}
	h, e := d.SHA256()
	if e != nil {
		return out, e
	}
	if !b.ports[d.Port] {
		return out, ErrUnavailable
	}
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	if closed || b.ctx.Err() != nil {
		return out, ErrUnavailable
	}
	epochs, e := b.epochs(ctx)
	if e != nil || epochs.Validate() != nil {
		return out, ErrUnavailable
	}
	return guestpreview.DiscoveryResult{Version: 1, Discovery: d, RequestSHA256: h, Epochs: epochs}, nil
}

// Open owns client even on rejection. Its return joins both forwarding loops;
// the attachment slot is retained until that join completes.
func (b *Bridge) Open(ctx context.Context, q guestpreview.Open, client net.Conn) error {
	return b.open(ctx, q, client, nil)
}
func (b *Bridge) open(ctx context.Context, q guestpreview.Open, client net.Conn, ready func() error) error {
	if client == nil || ctx == nil {
		return guestpreview.ErrInvalid
	}
	defer client.Close()
	if !b.ports[q.Identity.Port] {
		return ErrUnavailable
	}
	now := time.Now()
	deadline, valid := localLeaseDeadline(q.Request(), now)
	if !valid {
		return guestpreview.ErrInvalid
	}
	epochs, e := b.epochs(ctx)
	if e != nil || epochs != q.Identity.Epochs {
		return ErrUnavailable
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &stream{identity: q.Identity, deadline: deadline, sourceExpiry: q.ExpiresAt, hard: now.Add(guestpreview.MaxSession), client: client, done: make(chan struct{}), cancel: cancel}
	b.mu.Lock()
	if !time.Now().Before(deadline) || !q.ExpiresAt.After(time.Now()) {
		b.mu.Unlock()
		return guestpreview.ErrInvalid
	}
	if b.closed || b.ctx.Err() != nil || len(b.active) >= MaxStreams || b.seen[q.Identity.AttachmentID] || len(b.seen) >= maxAttachments {
		b.mu.Unlock()
		return ErrBusy
	}
	b.seen[q.Identity.AttachmentID] = true
	b.active[q.Identity.AttachmentID] = s
	b.mu.Unlock()
	defer func() { b.mu.Lock(); delete(b.active, q.Identity.AttachmentID); close(s.done); b.mu.Unlock() }()
	stopParent := context.AfterFunc(b.ctx, cancel)
	defer stopParent()
	callbackDone := make(chan struct{})
	stopIO := context.AfterFunc(run, func() {
		defer close(callbackDone)
		client.Close()
		b.mu.Lock()
		server := s.server
		b.mu.Unlock()
		if server != nil {
			server.Close()
		}
	})
	defer func() {
		cancel()
		client.Close()
		if !stopIO() {
			<-callbackDone
		}
	}()
	server, e := b.dial(run, q.Identity.Port)
	if e != nil {
		return e
	}
	defer server.Close()
	b.mu.Lock()
	s.server = server
	if run.Err() != nil {
		b.mu.Unlock()
		return run.Err()
	}
	e = client.SetDeadline(s.deadline)
	if e == nil {
		e = server.SetDeadline(s.deadline)
	}
	b.mu.Unlock()
	if e != nil {
		return e
	}
	epochs, e = b.epochs(run)
	if e != nil || epochs != s.identity.Epochs {
		return ErrUnavailable
	}
	if ready != nil {
		if e = ready(); e != nil {
			return e
		}
	}
	done := make(chan error, 2)
	budget := &byteBudget{remaining: MaxSessionBytes}
	go func() { done <- copyBounded(server, client, budget) }()
	go func() { done <- copyBounded(client, server, budget) }()
	e = <-done
	client.Close()
	server.Close()
	<-done
	return e
}

type byteBudget struct {
	mu        sync.Mutex
	remaining int64
}

func (b *byteBudget) take(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if int64(n) > b.remaining {
		return false
	}
	b.remaining -= int64(n)
	return true
}
func copyBounded(dst io.Writer, src io.Reader, budget *byteBudget) error {
	var buffer [guestpreview.MaxChunkBytes]byte
	for {
		n, e := src.Read(buffer[:])
		if n > 0 {
			if !budget.take(n) {
				return ErrUnavailable
			}
			written, err := dst.Write(buffer[:n])
			if err != nil {
				return err
			}
			if written != n {
				return io.ErrShortWrite
			}
		}
		if e != nil {
			return e
		}
	}
}
func (b *Bridge) Renew(ctx context.Context, q guestpreview.Renew) error {
	if ctx == nil || !b.ports[q.Identity.Port] {
		return guestpreview.ErrInvalid
	}
	now := time.Now()
	deadline, valid := localLeaseDeadline(q.Request(), now)
	if !valid {
		return guestpreview.ErrInvalid
	}
	epochs, e := b.epochs(ctx)
	if e != nil || epochs != q.Identity.Epochs {
		return ErrUnavailable
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.active[q.Identity.AttachmentID]
	now = time.Now()
	if !now.Before(deadline) || !q.ExpiresAt.After(now) {
		return guestpreview.ErrInvalid
	}
	if b.closed || b.ctx.Err() != nil || s == nil || s.identity != q.Identity || !now.Before(s.deadline) || !now.Before(s.hard) || !q.ExpiresAt.After(s.sourceExpiry) {
		return ErrUnavailable
	}
	if deadline.After(s.hard) {
		deadline = s.hard
	}
	if !deadline.After(s.deadline) {
		return ErrUnavailable
	}
	if e = s.client.SetDeadline(deadline); e != nil {
		s.cancel()
		return e
	}
	if s.server != nil {
		if e = s.server.SetDeadline(deadline); e != nil {
			s.cancel()
			return e
		}
	}
	s.deadline = deadline
	s.sourceExpiry = q.ExpiresAt
	return nil
}
func (b *Bridge) Close(ctx context.Context) error {
	if ctx == nil {
		return guestpreview.ErrInvalid
	}
	b.mu.Lock()
	b.closed = true
	streams := make([]*stream, 0, len(b.active))
	for _, s := range b.active {
		s.cancel()
		streams = append(streams, s)
	}
	b.mu.Unlock()
	for _, s := range streams {
		select {
		case <-s.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// Guest wall time is not the signed-authority boundary. Capture a bounded local
// monotonic lease once; slow epoch observations must not refresh that lease.
// The root helper still validates the exact signed expiry against trusted time.
func localLeaseDeadline(q guestpreview.Request, now time.Time) (time.Time, bool) {
	if q.Validate() != nil || !q.ExpiresAt.After(now) {
		return time.Time{}, false
	}
	duration := q.ExpiresAt.Sub(now)
	if duration > guestpreview.MaxLease {
		duration = guestpreview.MaxLease
	}
	return now.Add(duration), true
}
