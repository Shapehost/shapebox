package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/guestpreviewbridge"
	"net"
	"time"
)

type previewBackend interface {
	PreviewDial(context.Context) (net.Conn, error)
}
type previewConn struct {
	*desktopConn
	identity guestpreview.Identity
}

func (m *PersistentManager) previewOwner(ctx context.Context, r guestpreview.Runtime, port uint16) (previewBackend, error) {
	if !previewPortAllowed(m.p.PreviewPorts, port) {
		return nil, ErrInvalid
	}
	if m.closed || m.ctx.Err() != nil || m.lock == nil || m.active.State != "running" || m.active.OperationID != r.StartOperationID || m.active.CommandSHA256 != r.StartCommandSHA256 {
		return nil, ErrProfileConflict
	}
	if _, e := m.inspectLocked(ctx); e != nil {
		return nil, e
	}
	b, ok := m.session.(previewBackend)
	if !ok {
		return nil, ErrInvalid
	}
	return b, nil
}
func previewExchange(ctx context.Context, b previewBackend, q guestpreviewbridge.WireRequest, hash string) (net.Conn, guestpreviewbridge.WireResponse, error) {
	var out guestpreviewbridge.WireResponse
	c, e := b.PreviewDial(ctx)
	if e != nil {
		return nil, out, e
	}
	joined := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { c.Close(); close(joined) })
	defer func() {
		if !stop() {
			<-joined
		}
	}()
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
	if e = guestpreviewbridge.WriteFrame(c, q); e != nil {
		return nil, out, e
	}
	if e = guestpreviewbridge.ReadFrame(c, &out); e != nil || out.Version != 1 || !out.Accepted || out.RequestSHA256 != hash {
		return nil, out, ErrRecoveryRequired
	}
	ok = true
	return c, out, nil
}
func (m *PersistentManager) PreviewDiscover(ctx context.Context, d guestpreview.Discovery, g executiongrant.Grant, public string) (guestpreview.DiscoveryResult, error) {
	ctx, cancelCall := context.WithCancel(ctx)
	stopCall := context.AfterFunc(m.ctx, cancelCall)
	defer func() { stopCall(); cancelCall() }()

	var z guestpreview.DiscoveryResult
	if executiongrant.VerifyPreviewDiscovery(public, g, d, time.Now().UTC()) != nil {
		return z, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	b, e := m.previewOwner(ctx, d.Runtime, d.Port)
	if e != nil {
		return z, e
	}
	h, _ := d.SHA256()
	c, r, e := previewExchange(ctx, b, guestpreviewbridge.WireRequest{Version: 1, Discovery: &d}, h)
	if e != nil {
		return z, e
	}
	defer c.Close()
	if r.Discovery == nil || r.Discovery.GuestBootID != m.active.GuestBootID || !r.Discovery.ValidFor(d) || executiongrant.VerifyPreviewDiscovery(public, g, d, time.Now().UTC()) != nil {
		return z, ErrInvalid
	}
	return *r.Discovery, nil
}
func (m *PersistentManager) PreviewOpen(ctx context.Context, q guestpreview.Open, g executiongrant.Grant, public string) (net.Conn, error) {
	ctx, cancelCall := context.WithCancel(ctx)
	stopCall := context.AfterFunc(m.ctx, cancelCall)
	defer func() { stopCall(); cancelCall() }()

	if executiongrant.VerifyPreviewOpen(public, g, q, time.Now().UTC()) != nil {
		return nil, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.previews == nil {
		m.previews = map[string]*previewConn{}
	}
	for id, c := range m.previews {
		select {
		case <-c.done:
			delete(m.previews, id)
		default:
		}
	}
	if len(m.previews) >= 4 || m.previews[q.Identity.AttachmentID] != nil {
		return nil, ErrBusy
	}
	if q.Identity.GuestBootID != m.active.GuestBootID {
		return nil, ErrProfileConflict
	}
	b, e := m.previewOwner(ctx, q.Identity.Runtime, q.Identity.Port)
	if e != nil {
		return nil, e
	}
	r := q.Request()
	h, _ := q.SHA256()
	c, ack, e := previewExchange(ctx, b, guestpreviewbridge.WireRequest{Version: 1, Request: &r}, h)
	if e != nil {
		return nil, e
	}
	if ack.Discovery != nil || executiongrant.VerifyPreviewOpen(public, g, q, time.Now().UTC()) != nil {
		c.Close()
		return nil, ErrInvalid
	}
	if e = c.SetDeadline(q.ExpiresAt); e != nil {
		c.Close()
		return nil, e
	}
	owned := &previewConn{identity: q.Identity, desktopConn: &desktopConn{Conn: c, expiry: q.ExpiresAt, hard: time.Now().Add(guestpreview.MaxSession), done: make(chan struct{}), wake: make(chan struct{}, 1)}}
	m.previews[q.Identity.AttachmentID] = owned
	go owned.watch(m.ctx)
	return owned, nil
}
func (m *PersistentManager) PreviewRenew(ctx context.Context, q guestpreview.Renew, g executiongrant.Grant, public string) error {
	ctx, cancelCall := context.WithCancel(ctx)
	stopCall := context.AfterFunc(m.ctx, cancelCall)
	defer func() { stopCall(); cancelCall() }()

	if executiongrant.VerifyPreviewRenew(public, g, q, time.Now().UTC()) != nil {
		return ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if q.Identity.GuestBootID != m.active.GuestBootID {
		return ErrProfileConflict
	}
	b, e := m.previewOwner(ctx, q.Identity.Runtime, q.Identity.Port)
	if e != nil {
		return e
	}
	c := m.previews[q.Identity.AttachmentID]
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
	transport, ack, e := previewExchange(ctx, b, guestpreviewbridge.WireRequest{Version: 1, Request: &r}, h)
	if e != nil {
		return e
	}
	transport.Close()
	if ack.Discovery != nil {
		return ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || !time.Now().Before(c.expiry) || executiongrant.VerifyPreviewRenew(public, g, q, time.Now().UTC()) != nil {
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
func (f *PersistentFleet) PreviewDiscover(ctx context.Context, d guestpreview.Discovery, g executiongrant.Grant, p string) (guestpreview.DiscoveryResult, error) {
	m, e := f.ptyOwner(d.StartOperationID, d.StartCommandSHA256)
	if e != nil {
		return guestpreview.DiscoveryResult{}, e
	}
	return m.PreviewDiscover(ctx, d, g, p)
}
func (f *PersistentFleet) PreviewOpen(ctx context.Context, q guestpreview.Open, g executiongrant.Grant, p string) (net.Conn, error) {
	m, e := f.ptyOwner(q.Identity.StartOperationID, q.Identity.StartCommandSHA256)
	if e != nil {
		return nil, e
	}
	return m.PreviewOpen(ctx, q, g, p)
}
func (f *PersistentFleet) PreviewRenew(ctx context.Context, q guestpreview.Renew, g executiongrant.Grant, p string) error {
	m, e := f.ptyOwner(q.Identity.StartOperationID, q.Identity.StartCommandSHA256)
	if e != nil {
		return e
	}
	return m.PreviewRenew(ctx, q, g, p)
}
