package previewgateway

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"io"
	"net"
	"sync"
	"time"
)

// attach owns the pairing, claimed connection, authority watcher and terminal release.
func (g *Gateway) attach(ctx context.Context, cancel context.CancelFunc, adm admission, token, host string) (net.Conn, func(), error) {
	// Request limits charge the authenticated user (once for an anonymous
	// admission), then the stream slot and the relay's pending-pairing
	// reservation are taken for the stored route's user and project, never
	// the request's. All run inside the attach after authentication and the
	// open grant's authorization (reboot fence), and before the attachment
	// row is inserted: a refusal creates no durable attachment (SEC-10,
	// SEC-60) and a failed authentication charges nothing. The pairing table
	// is shared per user and project, and each node's in-flight calls per
	// project, so one tenant's pending pairings (a guest that never accepts
	// the port) cannot refuse another tenant's attaches.
	var slot func()
	var pairing *previewrelay.Pairing
	var admittedUser, admittedProject string
	admit := func(user, project, node string) (func(), error) {
		if e := g.admitPrincipal(adm, token, user); e != nil {
			return nil, e
		}
		release, scope, ok := g.slots.Acquire(user, project)
		if !ok {
			return nil, busyError{scope}
		}
		pair, scope, ok := g.broker.Reserve(node, user, project)
		if !ok {
			release()
			return nil, busyError{scope}
		}
		slot, pairing, admittedUser, admittedProject = release, pair, user, project
		return func() { pair.Release(); release() }, nil
	}
	call, end := context.WithTimeout(ctx, 8*time.Second)
	a, e := g.store.AttachPreviewAdmitted(call, token, host, admit)
	end()
	var limited rateLimitedError
	var busy busyError
	if e != nil {
		if !errors.As(e, &limited) && !errors.As(e, &busy) {
			g.forgetSession(token)
		}
		return nil, nil, e
	}
	release := func() {
		clean, end := context.WithTimeout(context.Background(), 5*time.Second)
		defer end()
		g.store.ReleasePreviewAttachment(clean, token, host, a.Identity.AttachmentID)
	}
	// discard removes an attachment whose open never reached a node, so it
	// does not count toward the route's retained bound (SEC-60).
	discard := func() {
		clean, end := context.WithTimeout(context.Background(), 5*time.Second)
		defer end()
		if g.store.DiscardPreviewAttachment(clean, token, host, a.Identity.AttachmentID) != nil {
			// Never leave it live: revoked, it is at least not renewable.
			g.store.ReleasePreviewAttachment(clean, token, host, a.Identity.AttachmentID)
		}
	}
	handedOff := false
	defer func() {
		if !handedOff && slot != nil {
			slot()
		}
	}()
	// Fail closed: the attachment must belong to the owner that was charged
	// and admitted.
	if slot == nil || pairing == nil || a.UserID != admittedUser || a.Identity.Runtime.ProjectID != admittedProject {
		if pairing != nil {
			pairing.Release()
		}
		release()
		return nil, nil, errUnavailable
	}
	q := guestpreview.Open{Version: 1, Identity: a.Identity, ExpiresAt: a.ExpiresAt}
	hash, _ := q.SHA256()
	nonce, data, cleanup, e := pairing.Prepare(ctx, a.Identity.NodeID, a.Identity.AttachmentID, hash)
	if e != nil {
		discard()
		return nil, nil, e
	}
	_, _, e = g.broker.Call(ctx, a.Identity.NodeID, previewrelay.Request{Open: &q, Grant: a.OpenGrant, Nonce: nonce})
	if e != nil {
		cleanup()
		if previewrelay.Unsent(e) {
			discard()
		}
		return nil, nil, e
	}
	// Only the peer that acknowledged Open can confirm the copy has joined.
	// A lost owner leaves the durable lease charged until expiry.
	closeOwner := func() {
		closeCtx, end := context.WithTimeout(context.Background(), 8*time.Second)
		defer end()
		if g.broker.CloseOwned(closeCtx, a.Identity.NodeID, a.Identity.AttachmentID) == nil {
			release()
		}
	}
	var raw net.Conn
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	select {
	case <-timer.C:
		cleanup()
		closeOwner()
		return nil, nil, errUnavailable
	case raw = <-data.Ready:
	case <-ctx.Done():
		cleanup()
		closeOwner()
		return nil, nil, ctx.Err()
	case <-data.Context.Done():
		cleanup()
		closeOwner()
		return nil, nil, errUnavailable
	}
	// A read can block across revocation. Check after reading guest data
	// and before each write to the guest, independently of idle checks.
	check := func() bool {
		if ctx.Err() != nil || data.Context.Err() != nil {
			cancel()
			return false
		}
		// Abort both directions on timeout even if the store has not
		// returned yet. Finish still joins the outstanding check.
		deadline := time.Now().Add(previewCheckInterval)
		call, end := context.WithDeadline(ctx, deadline)
		defer end()
		abort := context.AfterFunc(call, cancel)
		current, err := g.store.CheckPreviewAttachment(call, token, host, a.Identity.AttachmentID)
		if !abort() || !time.Now().Before(deadline) || err != nil || current.Identity != a.Identity || !time.Now().Before(current.ExpiresAt) ||
			call.Err() != nil || data.Context.Err() != nil {
			cancel()
			return false
		}
		return true
	}
	conn := &boundedConn{Conn: raw, remaining: 64 << 20, check: check}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	stopData := context.AfterFunc(data.Context, cancel)
	if err := conn.SetDeadline(a.ExpiresAt); err != nil {
		conn.Close()
		stop()
		stopData()
		cleanup()
		closeOwner()
		return nil, nil, err
	}
	// Opening and pairing can consume most of a grant's lease. Recheck current
	// authority before returning a connection on which HTTP bytes can be sent.
	call, end = context.WithTimeout(ctx, 4*time.Second)
	current, checkErr := g.store.CheckPreviewAttachment(call, token, host, a.Identity.AttachmentID)
	end()
	if checkErr != nil || current.Identity != a.Identity || !current.ExpiresAt.Equal(a.ExpiresAt) || !time.Now().Before(current.ExpiresAt) || ctx.Err() != nil || data.Context.Err() != nil {
		conn.Close()
		stop()
		stopData()
		cleanup()
		closeOwner()
		return nil, nil, errUnavailable
	}
	// Relay writes set their own socket deadline. Independently enforce
	// the last lease acknowledged by the node, including during renewal.
	leaseEnd := a.ExpiresAt
	leaseTimer := time.AfterFunc(time.Until(leaseEnd), cancel)
	joined := make(chan struct{})
	checked := make(chan struct{})
	go func() {
		defer close(checked)
		ticker := time.NewTicker(previewCheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if !check() {
				return
			}
		}
	}()
	go func() {
		defer close(joined)
		defer leaseTimer.Stop()
		tick := time.NewTicker(10 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			check, end := context.WithTimeout(ctx, 8*time.Second)
			next, e := g.store.RenewPreviewAttachment(check, token, host, a.Identity.AttachmentID)
			if e == nil && next.Identity == a.Identity {
				renew := guestpreview.Renew{Version: 1, Identity: next.Identity, ExpiresAt: next.ExpiresAt}
				grant, err := g.store.AuthorizePreviewRequest(check, token, host, renew.Request())
				e = err
				if e == nil {
					_, _, e = g.broker.Call(check, a.Identity.NodeID, previewrelay.Request{Renew: &renew, Grant: grant})
				}
				if e == nil {
					e = conn.SetDeadline(next.ExpiresAt)
				}
			} else if e == nil {
				e = errUnavailable
			}
			end()
			if e != nil || !next.ExpiresAt.After(leaseEnd) || !leaseTimer.Stop() || !time.Now().Before(leaseEnd) {
				cancel()
				return
			}
			leaseEnd = next.ExpiresAt
			leaseTimer.Reset(time.Until(leaseEnd))
		}
	}()
	finish := func() {
		cancel()
		conn.Close()
		<-joined
		<-checked
		stop()
		stopData()
		cleanup()
		closeOwner()
		slot()
	}
	handedOff = true
	return conn, finish, nil
}

const previewCheckInterval = 500 * time.Millisecond

// The aggregate budget includes request and response bytes, not just bodies.
type boundedConn struct {
	net.Conn
	mu        sync.Mutex
	remaining int64
	check     func() bool
	closed    bool
	io        sync.WaitGroup
	once      sync.Once
}

func (c *boundedConn) take(n int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if int64(n) > c.remaining {
		return false
	}
	c.remaining -= int64(n)
	return true
}
func (c *boundedConn) enter() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.io.Add(1)
	return true
}
func (c *boundedConn) Close() error {
	c.once.Do(func() { c.mu.Lock(); c.closed = true; c.mu.Unlock(); c.Conn.Close(); c.io.Wait() })
	return nil
}
func (c *boundedConn) Read(p []byte) (int, error) {
	if !c.enter() {
		return 0, net.ErrClosed
	}
	defer c.io.Done()
	if len(p) > previewrelay.MaxChunk {
		p = p[:previewrelay.MaxChunk]
	}
	n, e := c.Conn.Read(p)
	if n > 0 && (!c.take(n) || !c.check()) {
		clear(p[:n])
		c.Conn.Close()
		return 0, errUnavailable
	}
	return n, e
}
func (c *boundedConn) Write(p []byte) (int, error) {
	if !c.enter() {
		return 0, net.ErrClosed
	}
	defer c.io.Done()
	if !c.take(len(p)) {
		c.Conn.Close()
		return 0, errUnavailable
	}
	sent := 0
	for len(p) > 0 {
		if !c.check() {
			c.Conn.Close()
			return sent, errUnavailable
		}
		batch := p[:min(len(p), previewrelay.MaxChunk)]
		n, err := c.Conn.Write(batch)
		sent += n
		if err != nil {
			return sent, err
		}
		if n != len(batch) {
			return sent, io.ErrShortWrite
		}
		p = p[n:]
	}
	return sent, nil
}
