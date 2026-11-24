package previewgateway

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/guestpreview"
	"github.com/ccycv/agents-cloud/internal/previewrelay"
	"net"
	"sync"
	"time"
)

// attach owns the pairing, claimed connection, authority watcher and terminal release.
func (g *Gateway) attach(ctx context.Context, cancel context.CancelFunc, adm admission, token, host string) (net.Conn, func(), error) {
	// Request limits charge the authenticated user (once for an anonymous
	// admission), then the stream slot is taken for the stored route's user
	// and project, never the request's. Both run inside the attach after
	// authentication and before the attachment row is inserted: a refusal
	// creates no durable attachment (SEC-10) and a failed authentication
	// charges nothing.
	var slot func()
	var admittedUser, admittedProject string
	admit := func(user, project string) (func(), error) {
		if e := g.admitPrincipal(adm, token, user); e != nil {
			return nil, e
		}
		release, scope, ok := g.slots.Acquire(user, project)
		if !ok {
			return nil, busyError{scope}
		}
		slot, admittedUser, admittedProject = release, user, project
		return release, nil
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
	handedOff := false
	defer func() {
		if !handedOff && slot != nil {
			slot()
		}
	}()
	// Fail closed: the attachment must belong to the owner that was charged
	// and admitted.
	if slot == nil || a.UserID != admittedUser || a.Identity.Runtime.ProjectID != admittedProject {
		release()
		return nil, nil, errUnavailable
	}
	q := guestpreview.Open{Version: 1, Identity: a.Identity, ExpiresAt: a.ExpiresAt}
	call, end = context.WithTimeout(ctx, 8*time.Second)
	grant, e := g.store.AuthorizePreviewRequest(call, token, host, q.Request())
	end()
	if e != nil {
		release()
		return nil, nil, e
	}
	hash, _ := q.SHA256()
	nonce, data, cleanup, e := g.broker.Prepare(ctx, a.Identity.NodeID, a.Identity.AttachmentID, hash)
	if e != nil {
		release()
		return nil, nil, e
	}
	_, _, e = g.broker.Call(ctx, a.Identity.NodeID, previewrelay.Request{Open: &q, Grant: grant, Nonce: nonce})
	if e != nil {
		cleanup()
		return nil, nil, e
	}
	var raw net.Conn
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	select {
	case <-timer.C:
		cleanup()
		return nil, nil, errUnavailable
	case raw = <-data.Ready:
	case <-ctx.Done():
		cleanup()
		return nil, nil, ctx.Err()
	case <-data.Context.Done():
		cleanup()
		return nil, nil, errUnavailable
	}
	conn := &boundedConn{Conn: raw, remaining: 64 << 20}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	stopData := context.AfterFunc(data.Context, cancel)
	if err := conn.SetDeadline(a.ExpiresAt); err != nil {
		conn.Close()
		stop()
		stopData()
		cleanup()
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
		closeCtx, end := context.WithTimeout(context.Background(), 8*time.Second)
		_, _, closeErr := g.broker.Call(closeCtx, a.Identity.NodeID, previewrelay.Request{Close: a.Identity.AttachmentID})
		end()
		if closeErr == nil {
			release()
		}
		return nil, nil, errUnavailable
	}
	joined := make(chan struct{})
	checked := make(chan struct{})
	go func() {
		defer close(checked)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			call, end := context.WithTimeout(ctx, 4*time.Second)
			current, err := g.store.CheckPreviewAttachment(call, token, host, a.Identity.AttachmentID)
			end()
			if err != nil || current.Identity != a.Identity {
				cancel()
				return
			}
		}
	}()
	go func() {
		defer close(joined)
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
			if e != nil {
				cancel()
				return
			}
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
		// Close acknowledgement is emitted by the node only after its byte-copy joins.
		closeCtx, end := context.WithTimeout(context.Background(), 8*time.Second)
		_, _, err := g.broker.Call(closeCtx, a.Identity.NodeID, previewrelay.Request{Close: a.Identity.AttachmentID})
		end()
		if err == nil {
			release()
		} // Otherwise the bounded lease remains charged until expiry.
		slot()
	}
	handedOff = true
	return conn, finish, nil
}

// The aggregate budget includes request and response bytes, not just bodies.
type boundedConn struct {
	net.Conn
	mu        sync.Mutex
	remaining int64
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
	if len(p) > 32<<10 {
		p = p[:32<<10]
	}
	n, e := c.Conn.Read(p)
	if !c.take(n) {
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
	return c.Conn.Write(p)
}
