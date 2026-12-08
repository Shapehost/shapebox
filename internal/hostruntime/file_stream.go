package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestfilestreambridge"
	"net"
	"sync"
	"time"
)

type fileStreamBackend interface {
	FileStreamDial(context.Context) (net.Conn, error)
}
type fileStreamCall struct {
	cancel context.CancelFunc
	done   chan struct{}
}
type fileStreamConn struct {
	*desktopConn
	command, descriptor, operation string
}

func fileStreamScope(operation string) string {
	switch operation {
	case "prepare":
		return executiongrant.FileStreamPrepareScope
	case "write":
		return executiongrant.FileStreamWriteScope
	case "commit":
		return executiongrant.FileStreamCommitScope
	case "read":
		return executiongrant.FileStreamReadScope
	case "lookup":
		return executiongrant.FileStreamLookupScope
	case "release":
		return executiongrant.FileStreamReleaseScope
	}
	return ""
}
func (m *PersistentManager) beginFileStream(ctx context.Context, r guestfilestream.Runtime) (fileStreamBackend, context.Context, func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil || m.lock == nil || m.active.State != "running" || m.active.OperationID != r.StartOperationID || m.active.CommandSHA256 != r.StartCommandSHA256 || r.GuestBootID != "" && r.GuestBootID != m.active.GuestBootID {
		return nil, nil, nil, ErrProfileConflict
	}
	if m.fileStreamCall != nil {
		select {
		case <-m.fileStreamCall.done:
			m.fileStreamCall = nil
		default:
			return nil, nil, nil, ErrBusy
		}
	}
	if _, e := m.inspectLocked(ctx); e != nil {
		return nil, nil, nil, e
	}
	backend, ok := m.session.(fileStreamBackend)
	if !ok {
		return nil, nil, nil, ErrInvalid
	}
	call, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(m.ctx, cancel)
	a := &fileStreamCall{cancel: cancel, done: make(chan struct{})}
	m.fileStreamCall = a
	var once sync.Once
	finish := func() { once.Do(func() { stop(); cancel(); close(a.done) }) }
	return backend, call, finish, nil
}
func fileStreamExchange(ctx context.Context, b fileStreamBackend, q guestfilestreambridge.Request) (net.Conn, guestfilestreambridge.Response, error) {
	var out guestfilestreambridge.Response
	c, e := b.FileStreamDial(ctx)
	if e != nil {
		return nil, out, e
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	callbackDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(callbackDone); c.Close() })
	defer func() {
		if !stop() {
			<-callbackDone
		}
	}()
	deadline := q.ExpiresAt
	if maximum := time.Now().Add(guestfilestreambridge.MaxLease); deadline.After(maximum) {
		deadline = maximum
	}
	if d, yes := ctx.Deadline(); yes && d.Before(deadline) {
		deadline = d
	}
	c.SetDeadline(deadline)
	if e = guestfilestream.WriteMetadata(c, q); e != nil {
		return nil, out, e
	}
	if e = guestfilestream.ReadMetadata(c, &out); e != nil || !out.ValidFor(q) {
		return nil, out, ErrRecoveryRequired
	}
	if e = ctx.Err(); e != nil {
		return nil, out, e
	}
	ok = true
	return c, out, nil
}
func (m *PersistentManager) FileStreamDiscover(ctx context.Context, d guestfilestream.Discovery, g executiongrant.Grant, public string) (guestfilestream.DiscoveryResult, error) {
	var zero guestfilestream.DiscoveryResult
	if executiongrant.VerifyFileStreamDiscovery(public, g, d, time.Now().UTC()) != nil {
		return zero, ErrInvalid
	}
	b, call, finish, e := m.beginFileStream(ctx, d.Runtime)
	if e != nil {
		return zero, e
	}
	defer finish()
	q := guestfilestreambridge.Request{Version: guestfilestream.Version, Operation: "discover", Discovery: &d, ExpiresAt: g.Payload.ExpiresAt}
	conn, response, e := fileStreamExchange(call, b, q)
	if e != nil {
		return zero, e
	}
	conn.Close()
	if response.Discovery == nil || executiongrant.VerifyFileStreamDiscovery(public, g, d, time.Now().UTC()) != nil {
		return zero, ErrInvalid
	}
	finish()
	m.mu.Lock()
	boot := m.active.GuestBootID
	m.mu.Unlock()
	if response.Discovery.GuestBootID != boot {
		return zero, ErrProfileConflict
	}
	return *response.Discovery, nil
}
func (m *PersistentManager) FileStreamControl(ctx context.Context, operation string, c guestfilestream.Command, d *guestfilestream.Descriptor, g executiongrant.Grant, public string) (guestfilestream.Status, error) {
	var zero guestfilestream.Status
	if operation != "prepare" && operation != "commit" && operation != "lookup" && operation != "release" {
		return zero, ErrInvalid
	}
	if executiongrant.VerifyFileStreamFor(public, g, fileStreamScope(operation), c, d, time.Now().UTC()) != nil {
		return zero, ErrInvalid
	}
	b, call, finish, e := m.beginFileStream(ctx, c.Runtime)
	if e != nil {
		return zero, e
	}
	defer finish()
	q := guestfilestreambridge.Request{Version: guestfilestream.Version, Operation: operation, Command: &c, Descriptor: d, ExpiresAt: g.Payload.ExpiresAt}
	conn, response, e := fileStreamExchange(call, b, q)
	if e != nil {
		return zero, e
	}
	conn.Close()
	if response.Status == nil || !response.Status.ValidFor(c) || executiongrant.VerifyFileStreamFor(public, g, fileStreamScope(operation), c, d, time.Now().UTC()) != nil {
		return zero, ErrInvalid
	}
	return *response.Status, nil
}
func (m *PersistentManager) FileStreamOpen(ctx context.Context, operation string, c guestfilestream.Command, d guestfilestream.Descriptor, g executiongrant.Grant, public string) (net.Conn, error) {
	if operation != "write" && operation != "read" {
		return nil, ErrInvalid
	}
	if executiongrant.VerifyFileStreamFor(public, g, fileStreamScope(operation), c, &d, time.Now().UTC()) != nil {
		return nil, ErrInvalid
	}
	b, call, finish, e := m.beginFileStream(ctx, c.Runtime)
	if e != nil {
		return nil, e
	}
	defer finish()
	m.mu.Lock()
	if m.fileStream != nil {
		select {
		case <-m.fileStream.Done():
			m.fileStream = nil
		default:
			m.mu.Unlock()
			return nil, ErrBusy
		}
	}
	m.mu.Unlock()
	q := guestfilestreambridge.Request{Version: guestfilestream.Version, Operation: operation, Command: &c, Descriptor: &d, ExpiresAt: g.Payload.ExpiresAt}
	conn, response, e := fileStreamExchange(call, b, q)
	if e != nil {
		return nil, e
	}
	finish()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil || m.active.State != "running" || m.active.OperationID != c.StartOperationID || response.Status != nil || executiongrant.VerifyFileStreamFor(public, g, fileStreamScope(operation), c, &d, time.Now().UTC()) != nil {
		conn.Close()
		return nil, ErrInvalid
	}
	if e = conn.SetDeadline(g.Payload.ExpiresAt); e != nil {
		conn.Close()
		return nil, e
	}
	hash, _ := c.SHA256()
	dh, _ := d.SHA256()
	owned := &fileStreamConn{desktopConn: &desktopConn{Conn: conn, expiry: g.Payload.ExpiresAt, hard: time.Now().Add(guestfilestream.MaxLifetime), done: make(chan struct{}), wake: make(chan struct{}, 1)}, command: hash, descriptor: dh, operation: operation}
	m.fileStream = owned
	go owned.watch(m.ctx)
	return owned, nil
}
func (m *PersistentManager) FileStreamRenew(ctx context.Context, operation string, c guestfilestream.Command, d guestfilestream.Descriptor, g executiongrant.Grant, public string) error {
	if operation != "write" && operation != "read" {
		return ErrInvalid
	}
	if executiongrant.VerifyFileStreamFor(public, g, fileStreamScope(operation), c, &d, time.Now().UTC()) != nil {
		return ErrInvalid
	}
	b, call, finish, e := m.beginFileStream(ctx, c.Runtime)
	if e != nil {
		return e
	}
	defer finish()
	m.mu.Lock()
	active := m.fileStream
	m.mu.Unlock()
	if active == nil {
		return ErrInvalid
	}
	hash, _ := c.SHA256()
	dh, _ := d.SHA256()
	active.mu.Lock()
	valid := !active.closed && active.command == hash && active.descriptor == dh && active.operation == operation && time.Now().Before(active.expiry) && g.Payload.ExpiresAt.After(active.expiry) && !g.Payload.ExpiresAt.After(active.hard)
	active.mu.Unlock()
	if !valid {
		return ErrInvalid
	}
	q := guestfilestreambridge.Request{Version: guestfilestream.Version, Operation: operation, Command: &c, Descriptor: &d, ExpiresAt: g.Payload.ExpiresAt, Renew: true}
	conn, _, e := fileStreamExchange(call, b, q)
	if e != nil {
		return e
	}
	conn.Close()
	active.mu.Lock()
	defer active.mu.Unlock()
	if active.closed || !time.Now().Before(active.expiry) || executiongrant.VerifyFileStreamFor(public, g, fileStreamScope(operation), c, &d, time.Now().UTC()) != nil {
		return ErrInvalid
	}
	if e = active.Conn.SetDeadline(g.Payload.ExpiresAt); e != nil {
		return e
	}
	active.expiry = g.Payload.ExpiresAt
	select {
	case active.wake <- struct{}{}:
	default:
	}
	return nil
}
func (m *PersistentManager) cancelFileStream() error {
	if m.fileStreamCall != nil {
		m.fileStreamCall.cancel()
		select {
		case <-m.fileStreamCall.done:
			m.fileStreamCall = nil
		case <-time.After(5 * time.Second):
			return ErrRecoveryRequired
		}
	}
	if m.fileStream != nil {
		m.fileStream.Close()
		m.fileStream = nil
	}
	return nil
}
func (f *PersistentFleet) FileStreamDiscover(ctx context.Context, d guestfilestream.Discovery, g executiongrant.Grant, p string) (guestfilestream.DiscoveryResult, error) {
	m, e := f.ptyOwner(d.StartOperationID, d.StartCommandSHA256)
	if e != nil {
		return guestfilestream.DiscoveryResult{}, e
	}
	return m.FileStreamDiscover(ctx, d, g, p)
}
func (f *PersistentFleet) FileStreamControl(ctx context.Context, op string, c guestfilestream.Command, d *guestfilestream.Descriptor, g executiongrant.Grant, p string) (guestfilestream.Status, error) {
	m, e := f.ptyOwner(c.StartOperationID, c.StartCommandSHA256)
	if e != nil {
		return guestfilestream.Status{}, e
	}
	return m.FileStreamControl(ctx, op, c, d, g, p)
}
func (f *PersistentFleet) FileStreamOpen(ctx context.Context, op string, c guestfilestream.Command, d guestfilestream.Descriptor, g executiongrant.Grant, p string) (net.Conn, error) {
	m, e := f.ptyOwner(c.StartOperationID, c.StartCommandSHA256)
	if e != nil {
		return nil, e
	}
	return m.FileStreamOpen(ctx, op, c, d, g, p)
}
func (f *PersistentFleet) FileStreamRenew(ctx context.Context, op string, c guestfilestream.Command, d guestfilestream.Descriptor, g executiongrant.Grant, p string) error {
	m, e := f.ptyOwner(c.StartOperationID, c.StartCommandSHA256)
	if e != nil {
		return e
	}
	return m.FileStreamRenew(ctx, op, c, d, g, p)
}
