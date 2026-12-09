// Package guestdesktopbridge owns bounded guest desktop streams. It exposes no
// listener: a future adapter must enforce host CID 2 and host authority first.
// Guest-side leases bound cleanup only; the gateway remains the RFB/input and
// signed-authority enforcement boundary.
package guestdesktopbridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"io"
	"net"
	"sync"
	"time"
)

var ErrBusy = errors.New("desktop stream busy")
var ErrUnavailable = errors.New("desktop stream unavailable")

const maxAttachments = 1024

// EpochProvider reports the guest boot and desktop epochs. Its AgentEpoch is
// ignored; the bridge substitutes the epoch it minted in New.
type EpochProvider func(context.Context) (guestdesktop.Epochs, error)
type stream struct {
	identity       guestdesktop.Identity
	deadline, hard time.Time
	sourceExpiry   time.Time
	client, server net.Conn
	done           chan struct{}
	cancel         context.CancelFunc
}
type Bridge struct {
	mu           sync.Mutex
	ctx          context.Context
	epochs       EpochProvider
	dial         func(context.Context) (net.Conn, error)
	policy       guestdesktop.Policy
	policyCheck  func(context.Context, guestdesktop.Policy) bool
	dialIdentity func(context.Context, guestdesktop.Identity) (net.Conn, error)
	active       *stream
	seen         map[string]bool
	agentEpoch   string
	closed       bool
}

// New requires epochs read from the actual boot and desktop supervisor. It
// neither invents display epochs nor trusts discovery request epoch values.
// The bridge mints its own agent epoch and replaces the provider's: retired
// attachment IDs are manager-lifetime memory, so every recreated bridge must
// carry a fresh authority epoch that rejects attachments bound to an older one.
func New(ctx context.Context, epochs EpochProvider) (*Bridge, error) {
	if ctx == nil || epochs == nil {
		return nil, guestdesktop.ErrInvalid
	}
	var raw [16]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return nil, ErrUnavailable
	}
	agent := hex.EncodeToString(raw[:])
	owned := func(ctx context.Context) (guestdesktop.Epochs, error) {
		current, e := epochs(ctx)
		current.AgentEpoch = agent
		return current, e
	}
	current, e := owned(ctx)
	if e != nil || current.Validate() != nil {
		return nil, ErrUnavailable
	}
	return &Bridge{ctx: ctx, epochs: owned, agentEpoch: agent, seen: map[string]bool{}, policy: guestdesktop.FixedPolicy(), dial: func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", "127.0.0.1:5901")
	}}, nil
}

// Epochs reports the current authority epochs, including this bridge's own
// agent epoch.
func (b *Bridge) Epochs(ctx context.Context) (guestdesktop.Epochs, error) { return b.epochs(ctx) }
func (b *Bridge) Discover(ctx context.Context, d guestdesktop.Discovery) (guestdesktop.DiscoveryResult, error) {
	var out guestdesktop.DiscoveryResult
	h, e := d.SHA256()
	if e != nil {
		return out, e
	}
	if !b.acceptPolicy(ctx, d.Policy) {
		return out, guestdesktop.ErrInvalid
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
	return guestdesktop.DiscoveryResult{Version: 1, Discovery: d, RequestSHA256: h, Epochs: epochs}, nil
}

// Open owns client even on rejection. Its return joins both forwarding loops;
// the single stream slot is retained until that join completes.
func (b *Bridge) Open(ctx context.Context, q guestdesktop.Open, client net.Conn) error {
	return b.open(ctx, q, client, nil)
}
func (b *Bridge) open(ctx context.Context, q guestdesktop.Open, client net.Conn, ready func() error) error {
	if client == nil {
		return guestdesktop.ErrInvalid
	}
	defer client.Close()
	now := time.Now()
	deadline, valid := localLeaseDeadline(q.Request(), now)
	if !valid || !b.acceptPolicy(ctx, q.Identity.Policy) {
		return guestdesktop.ErrInvalid
	}
	epochs, e := b.epochs(ctx)
	if e != nil || epochs != q.Identity.Epochs {
		return ErrUnavailable
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &stream{identity: q.Identity, deadline: deadline, sourceExpiry: q.ExpiresAt, hard: now.Add(guestdesktop.MaxSession), client: client, done: make(chan struct{}), cancel: cancel}
	b.mu.Lock()
	if !time.Now().Before(deadline) || !q.ExpiresAt.After(time.Now()) {
		b.mu.Unlock()
		return guestdesktop.ErrInvalid
	}
	if b.closed || b.ctx.Err() != nil || b.active != nil || b.seen[q.Identity.AttachmentID] || len(b.seen) >= maxAttachments {
		b.mu.Unlock()
		return ErrBusy
	}
	b.seen[q.Identity.AttachmentID] = true
	b.active = s
	b.mu.Unlock()
	defer func() { b.mu.Lock(); b.active = nil; close(s.done); b.mu.Unlock() }()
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
	var server net.Conn
	if b.dialIdentity != nil {
		server, e = b.dialIdentity(run, q.Identity)
	} else {
		server, e = b.dial(run)
	}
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
	go func() { done <- copyBounded(server, client) }()
	go func() { done <- copyBounded(client, server) }()
	e = <-done
	client.Close()
	server.Close()
	<-done
	return e
}
func copyBounded(dst io.Writer, src io.Reader) error {
	var buffer [guestdesktop.MaxChunkBytes]byte
	_, e := io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, buffer[:])
	return e
}
func (b *Bridge) Renew(ctx context.Context, q guestdesktop.Renew) error {
	now := time.Now()
	deadline, valid := localLeaseDeadline(q.Request(), now)
	if !valid {
		return guestdesktop.ErrInvalid
	}
	epochs, e := b.epochs(ctx)
	if e != nil || epochs != q.Identity.Epochs {
		return ErrUnavailable
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.active
	now = time.Now()
	if !now.Before(deadline) || !q.ExpiresAt.After(now) {
		return guestdesktop.ErrInvalid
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
	b.mu.Lock()
	b.closed = true
	s := b.active
	if s != nil {
		s.cancel()
	}
	b.mu.Unlock()
	if s == nil {
		return nil
	}
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Guest wall time is not the signed-authority boundary. Capture a bounded local
// monotonic lease once; slow epoch observations must not refresh that lease.
// The root helper still validates the exact signed expiry against trusted time.
func localLeaseDeadline(q guestdesktop.Request, now time.Time) (time.Time, bool) {
	if q.Validate() != nil || !q.ExpiresAt.After(now) {
		return time.Time{}, false
	}
	duration := q.ExpiresAt.Sub(now)
	if duration > guestdesktop.MaxLease {
		duration = guestdesktop.MaxLease
	}
	return now.Add(duration), true
}

func (b *Bridge) acceptPolicy(ctx context.Context, p guestdesktop.Policy) bool {
	if p.Validate() != nil {
		return false
	}
	if b.policyCheck != nil {
		return b.policyCheck(ctx, p)
	}
	return p == b.policy
}
