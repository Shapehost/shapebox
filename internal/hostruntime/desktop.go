package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestdesktop"
	"github.com/ccycv/agents-cloud/internal/guestdesktopbridge"
	"net"
	"sync"
	"time"
)

type desktopBackend interface {
	DesktopDial(context.Context) (net.Conn, error)
}
type desktopConn struct {
	net.Conn
	mu           sync.Mutex
	io           sync.WaitGroup
	closed       bool
	done         chan struct{}
	identity     guestdesktop.Identity
	expiry, hard time.Time
	wake         chan struct{}
	once         sync.Once
}

func (c *desktopConn) enter() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.io.Add(1)
	return true
}
func (c *desktopConn) Read(b []byte) (int, error) {
	if !c.enter() {
		return 0, net.ErrClosed
	}
	defer c.io.Done()
	return c.Conn.Read(b)
}
func (c *desktopConn) Write(b []byte) (int, error) {
	if !c.enter() {
		return 0, net.ErrClosed
	}
	defer c.io.Done()
	return c.Conn.Write(b)
}
func (c *desktopConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		c.Conn.Close()
		c.io.Wait()
		close(c.done)
	})
	return nil
}
func (c *desktopConn) watch(ctx context.Context) {
	for {
		c.mu.Lock()
		expiry := c.expiry
		c.mu.Unlock()
		timer := time.NewTimer(time.Until(expiry))
		select {
		case <-ctx.Done():
			timer.Stop()
			c.Close()
			return
		case <-c.done:
			timer.Stop()
			return
		case <-c.wake:
			timer.Stop()
		case <-timer.C:
			c.mu.Lock()
			expired := !time.Now().Before(c.expiry)
			c.mu.Unlock()
			if expired {
				c.Close()
				return
			}
		}
	}
}
func (m *PersistentManager) desktopOwner(ctx context.Context, r guestdesktop.Runtime, policy guestdesktop.Policy) (desktopBackend, error) {
	if policy.Validate() != nil || (policy == guestdesktop.AndroidPolicy() && (m.p.AndroidBoot == nil || !validAndroidBootProfile(m.p))) {
		return nil, ErrProfileConflict
	}
	if m.closed || m.ctx.Err() != nil || m.lock == nil || m.active.State != "running" || m.active.OperationID != r.StartOperationID || m.active.CommandSHA256 != r.StartCommandSHA256 {
		return nil, ErrProfileConflict
	}
	if _, e := m.inspectLocked(ctx); e != nil {
		return nil, e
	}
	b, ok := m.session.(desktopBackend)
	if !ok {
		return nil, ErrInvalid
	}
	return b, nil
}
func desktopExchange(ctx context.Context, b desktopBackend, q guestdesktopbridge.WireRequest, hash string) (net.Conn, guestdesktopbridge.WireResponse, error) {
	var out guestdesktopbridge.WireResponse
	c, e := b.DesktopDial(ctx)
	if e != nil {
		return nil, out, e
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	if d, yes := ctx.Deadline(); yes && d.Before(deadline) {
		deadline = d
	}
	c.SetDeadline(deadline)
	if e = guestdesktopbridge.WriteFrame(c, q); e != nil {
		return nil, out, e
	}
	if e = guestdesktopbridge.ReadFrame(c, &out); e != nil || out.Version != 1 || !out.Accepted || out.RequestSHA256 != hash {
		return nil, out, ErrRecoveryRequired
	}
	ok = true
	return c, out, nil
}
func (m *PersistentManager) DesktopDiscover(ctx context.Context, d guestdesktop.Discovery, g executiongrant.Grant, public string) (guestdesktop.DiscoveryResult, error) {
	var z guestdesktop.DiscoveryResult
	if executiongrant.VerifyDesktopDiscovery(public, g, d, time.Now().UTC()) != nil {
		return z, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	b, e := m.desktopOwner(ctx, d.Runtime, d.Policy)
	if e != nil {
		return z, e
	}
	h, _ := d.SHA256()
	c, r, e := desktopExchange(ctx, b, guestdesktopbridge.WireRequest{Version: 1, Discovery: &d}, h)
	if e != nil {
		return z, e
	}
	defer c.Close()
	if r.Discovery == nil || r.Discovery.GuestBootID != m.active.GuestBootID || !r.Discovery.ValidFor(d) || executiongrant.VerifyDesktopDiscovery(public, g, d, time.Now().UTC()) != nil {
		return z, ErrInvalid
	}
	return *r.Discovery, nil
}
func (m *PersistentManager) DesktopOpen(ctx context.Context, q guestdesktop.Open, g executiongrant.Grant, public string) (net.Conn, error) {
	if executiongrant.VerifyDesktopOpen(public, g, q, time.Now().UTC()) != nil {
		return nil, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.desktop != nil {
		select {
		case <-m.desktop.done:
			m.desktop = nil
		default:
			return nil, ErrBusy
		}
	}
	if q.Identity.GuestBootID != m.active.GuestBootID {
		return nil, ErrProfileConflict
	}
	b, e := m.desktopOwner(ctx, q.Identity.Runtime, q.Identity.Policy)
	if e != nil {
		return nil, e
	}
	r := q.Request()
	h, _ := q.SHA256()
	c, ack, e := desktopExchange(ctx, b, guestdesktopbridge.WireRequest{Version: 1, Request: &r}, h)
	if e != nil {
		return nil, e
	}
	if ack.Discovery != nil || executiongrant.VerifyDesktopOpen(public, g, q, time.Now().UTC()) != nil {
		c.Close()
		return nil, ErrInvalid
	}
	if e = c.SetDeadline(q.ExpiresAt); e != nil {
		c.Close()
		return nil, e
	}
	owned := &desktopConn{Conn: c, identity: q.Identity, expiry: q.ExpiresAt, hard: time.Now().Add(guestdesktop.MaxSession), done: make(chan struct{}), wake: make(chan struct{}, 1)}
	m.desktop = owned
	go owned.watch(m.ctx)
	return owned, nil
}
func (m *PersistentManager) DesktopRenew(ctx context.Context, q guestdesktop.Renew, g executiongrant.Grant, public string) error {
	if executiongrant.VerifyDesktopRenew(public, g, q, time.Now().UTC()) != nil {
		return ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if q.Identity.GuestBootID != m.active.GuestBootID {
		return ErrProfileConflict
	}
	b, e := m.desktopOwner(ctx, q.Identity.Runtime, q.Identity.Policy)
	if e != nil {
		return e
	}
	c := m.desktop
	if c == nil {
		return ErrInvalid
	}
	c.mu.Lock()
	valid := !c.closed && c.identity == q.Identity && time.Now().Before(c.expiry) && q.ExpiresAt.After(c.expiry) && !q.ExpiresAt.After(c.hard)
	c.mu.Unlock()
	if !valid {
		return ErrInvalid
	}
	r := q.Request()
	h, _ := q.SHA256()
	transport, ack, e := desktopExchange(ctx, b, guestdesktopbridge.WireRequest{Version: 1, Request: &r}, h)
	if e != nil {
		return e
	}
	transport.Close()
	if ack.Discovery != nil {
		return ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || !time.Now().Before(c.expiry) || executiongrant.VerifyDesktopRenew(public, g, q, time.Now().UTC()) != nil {
		return ErrInvalid
	}
	if e = c.Conn.SetDeadline(q.ExpiresAt); e != nil {
		return e
	}
	c.expiry = q.ExpiresAt
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return nil
}
func (f *PersistentFleet) DesktopDiscover(ctx context.Context, d guestdesktop.Discovery, g executiongrant.Grant, p string) (guestdesktop.DiscoveryResult, error) {
	m, e := f.ptyOwner(d.StartOperationID, d.StartCommandSHA256)
	if e != nil {
		return guestdesktop.DiscoveryResult{}, e
	}
	return m.DesktopDiscover(ctx, d, g, p)
}
func (f *PersistentFleet) DesktopOpen(ctx context.Context, q guestdesktop.Open, g executiongrant.Grant, p string) (net.Conn, error) {
	m, e := f.ptyOwner(q.Identity.StartOperationID, q.Identity.StartCommandSHA256)
	if e != nil {
		return nil, e
	}
	return m.DesktopOpen(ctx, q, g, p)
}
func (f *PersistentFleet) DesktopRenew(ctx context.Context, q guestdesktop.Renew, g executiongrant.Grant, p string) error {
	m, e := f.ptyOwner(q.Identity.StartOperationID, q.Identity.StartCommandSHA256)
	if e != nil {
		return e
	}
	return m.DesktopRenew(ctx, q, g, p)
}

// Done closes only after the host lease has closed its transport and joined IO.
func (c *desktopConn) Done() <-chan struct{} { return c.done }
