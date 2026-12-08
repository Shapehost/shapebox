package guestfilestreambridge

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"io"
	"net"
	"sync"
	"time"
)

type Engine interface {
	Prepare(context.Context, guestfilestream.Command) (guestfilestream.Descriptor, error)
	Write(context.Context, guestfilestream.Command, io.ReadCloser) (guestfilestream.Descriptor, error)
	Commit(context.Context, guestfilestream.Command, guestfilestream.Descriptor) (guestfilestream.Receipt, error)
	Read(context.Context, guestfilestream.Command, guestfilestream.Descriptor, io.WriteCloser) (guestfilestream.Receipt, error)
	Lookup(context.Context, guestfilestream.Command) (guestfilestream.Status, error)
	Release(context.Context, guestfilestream.Command) (guestfilestream.Receipt, error)
	Sweep(context.Context, time.Time) error
	Repair(context.Context, guestfilestream.RepairRequest) (guestfilestream.RepairReport, error)
	Close(context.Context) error
}
type EpochProvider func(context.Context) (string, string, error)
type active struct {
	command, descriptor, operation string
	deadline, hard, sourceExpiry   time.Time
	conn                           net.Conn
	cancel                         context.CancelFunc
	done, wake                     chan struct{}
}
type Bridge struct {
	engine Engine
	epochs EpochProvider
	mu     sync.Mutex
	active *active
	closed bool
}

func New(engine Engine, epochs EpochProvider) (*Bridge, error) {
	if engine == nil || epochs == nil {
		return nil, guestfilestream.ErrInvalid
	}
	return &Bridge{engine: engine, epochs: epochs}, nil
}
func guestDeadline(until, now time.Time) (time.Time, error) {
	if !until.After(now) {
		return time.Time{}, guestfilestream.ErrInvalid
	}
	duration := until.Sub(now)
	if duration > MaxLease {
		duration = MaxLease
	}
	return now.Add(duration), nil
}
func (b *Bridge) Close(ctx context.Context) error {
	b.mu.Lock()
	b.closed = true
	a := b.active
	if a != nil {
		a.cancel()
		a.conn.Close()
	}
	b.mu.Unlock()
	if a != nil {
		select {
		case <-a.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return b.engine.Close(ctx)
}
func (b *Bridge) Serve(ctx context.Context, listener net.Listener) error {
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	defer listener.Close()
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	defer func() { b.Close(context.Background()); wg.Wait() }()
	sweepDone := make(chan struct{})
	sweepCtx, cancelSweep := context.WithCancel(ctx)
	defer func() { cancelSweep(); <-sweepDone }()
	go func() {
		defer close(sweepDone)
		timer := time.NewTicker(30 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-sweepCtx.Done():
				return
			case now := <-timer.C:
				b.engine.Sweep(sweepCtx, now.UTC())
			}
		}
	}()
	for {
		c, e := listener.Accept()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return e
		}
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func() { defer wg.Done(); defer func() { <-slots }(); b.ServeConn(ctx, c) }()
		default:
			c.Close()
		}
	}
}
func (b *Bridge) ServeConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var q Request
	if guestfilestream.ReadMetadata(c, &q) != nil || q.Validate() != nil {
		return
	}
	deadline, e := guestDeadline(q.ExpiresAt, time.Now())
	if e != nil {
		return
	}
	if q.Renew {
		if b.renew(ctx, q, deadline) == nil {
			b.reply(c, q, nil, nil)
		}
		return
	}
	if q.Operation == "read" || q.Operation == "write" {
		b.stream(ctx, c, q, deadline)
		return
	}
	call, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	c.SetDeadline(deadline)
	// Control requests have no trailing request bytes. Observe host disconnect
	// during guest disk work; cancellation joins before releasing the handler.
	disconnected := make(chan struct{})
	go func() { defer close(disconnected); var extra [1]byte; c.Read(extra[:]); cancel() }()
	defer func() { c.Close(); <-disconnected }()
	if q.Operation == "repair" {
		report, e := b.engine.Repair(call, *q.Repair)
		if e == nil && report.ValidFor(*q.Repair) {
			h, _ := q.SHA256()
			guestfilestream.WriteMetadata(c, Response{Version: guestfilestream.Version, RequestSHA256: h, Accepted: true, Repair: &report})
		}
		return
	}
	if q.Operation == "discover" {
		boot, epoch, e := b.epochs(call)
		if e != nil {
			return
		}
		hash, _ := q.Discovery.SHA256()
		out := guestfilestream.DiscoveryResult{Version: guestfilestream.Version, Discovery: *q.Discovery, RequestSHA256: hash, GuestBootID: boot, AgentEpoch: epoch}
		if out.ValidFor(*q.Discovery) {
			b.reply(c, q, &out, nil)
		}
		return
	}
	command := *q.Command
	var status guestfilestream.Status
	switch q.Operation {
	case "prepare":
		d, e := b.engine.Prepare(call, command)
		if e != nil {
			return
		}
		state := "prepared"
		if command.Action == guestfilestream.ActionPut {
			state = "reserved"
		}
		status = guestfilestream.Status{Command: command, State: state, Descriptor: &d}
	case "commit":
		r, e := b.engine.Commit(call, command, *q.Descriptor)
		state := "committed"
		if errors.Is(e, guestfilestream.ErrTargetExists) {
			// A definitive publish refusal (BRW-83): the transfer is
			// released, and its receipt carries the typed failure.
			state, e = "released", nil
		}
		if e != nil {
			return
		}
		status = guestfilestream.Status{Command: command, State: state, Descriptor: q.Descriptor, Receipt: &r}
	case "lookup":
		status, e = b.engine.Lookup(call, command)
		if e != nil {
			return
		}
	case "release":
		_, e = b.engine.Release(call, command)
		if e != nil {
			return
		}
		status, e = b.engine.Lookup(call, command)
		if e != nil {
			return
		}
	default:
		return
	}
	if status.ValidFor(command) {
		b.reply(c, q, nil, &status)
	}
}
func (b *Bridge) reply(c net.Conn, q Request, d *guestfilestream.DiscoveryResult, s *guestfilestream.Status) error {
	h, _ := q.SHA256()
	return guestfilestream.WriteMetadata(c, Response{Version: guestfilestream.Version, RequestSHA256: h, Accepted: true, Discovery: d, Status: s})
}
func (b *Bridge) renew(ctx context.Context, q Request, deadline time.Time) error {
	boot, epoch, e := b.epochs(ctx)
	if e != nil || boot != q.Command.GuestBootID || epoch != q.Command.AgentEpoch {
		return guestfilestream.ErrConflict
	}
	hash, _ := q.Command.SHA256()
	dh, _ := q.Descriptor.SHA256()
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	a := b.active
	if b.closed || a == nil || a.command != hash || a.descriptor != dh || a.operation != q.Operation || !now.Before(a.deadline) || !now.Before(deadline) || !now.Before(a.hard) || !q.ExpiresAt.After(a.sourceExpiry) {
		return guestfilestream.ErrConflict
	}
	if deadline.After(a.hard) {
		deadline = a.hard
	}
	if !deadline.After(a.deadline) {
		return guestfilestream.ErrConflict
	}
	if e = a.conn.SetDeadline(deadline); e != nil {
		a.cancel()
		return e
	}
	a.deadline = deadline
	a.sourceExpiry = q.ExpiresAt
	select {
	case a.wake <- struct{}{}:
	default:
	}
	return nil
}
func (b *Bridge) stream(parent context.Context, c net.Conn, q Request, deadline time.Time) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	hash, _ := q.Command.SHA256()
	dh, _ := q.Descriptor.SHA256()
	a := &active{command: hash, descriptor: dh, operation: q.Operation, deadline: deadline, hard: time.Now().Add(guestfilestream.MaxLifetime), sourceExpiry: q.ExpiresAt, conn: c, cancel: cancel, done: make(chan struct{}), wake: make(chan struct{}, 1)}
	b.mu.Lock()
	if b.closed || b.active != nil || !time.Now().Before(deadline) {
		b.mu.Unlock()
		return
	}
	b.active = a
	b.mu.Unlock()
	watcher := make(chan struct{})
	go func() {
		defer close(watcher)
		for {
			b.mu.Lock()
			until := a.deadline
			b.mu.Unlock()
			timer := time.NewTimer(time.Until(until))
			select {
			case <-ctx.Done():
				timer.Stop()
				c.Close()
				return
			case <-a.wake:
				timer.Stop()
			case <-timer.C:
				b.mu.Lock()
				expired := !time.Now().Before(a.deadline)
				b.mu.Unlock()
				if expired {
					cancel()
					c.Close()
					return
				}
			}
		}
	}()
	defer func() {
		cancel()
		c.Close()
		<-watcher
		b.mu.Lock()
		b.active = nil
		close(a.done)
		b.mu.Unlock()
	}()
	if c.SetDeadline(deadline) != nil {
		return
	}
	boot, epoch, e := b.epochs(ctx)
	if e != nil || boot != q.Command.GuestBootID || epoch != q.Command.AgentEpoch {
		return
	}
	if b.reply(c, q, nil, nil) != nil {
		return
	}
	var status guestfilestream.Status
	if q.Operation == "write" {
		reader, writer := io.Pipe()
		type result struct {
			d guestfilestream.Descriptor
			e error
		}
		done := make(chan result, 1)
		go func() {
			d, e := b.engine.Write(ctx, *q.Command, reader)
			done <- result{d, e}
			c.SetReadDeadline(time.Now())
		}()
		err := guestfilestream.ReceivePayload(writer, c, *q.Descriptor)
		writer.CloseWithError(err)
		out := <-done
		reader.Close()
		if err != nil || out.e != nil || out.d != *q.Descriptor {
			return
		}
		b.mu.Lock()
		until := a.deadline
		b.mu.Unlock()
		if c.SetReadDeadline(until) != nil {
			return
		}
		status = guestfilestream.Status{Command: *q.Command, State: "prepared", Descriptor: &out.d}
	} else {
		reader, writer := io.Pipe()
		type result struct {
			r guestfilestream.Receipt
			e error
		}
		done := make(chan result, 1)
		go func() { r, e := b.engine.Read(ctx, *q.Command, *q.Descriptor, writer); done <- result{r, e} }()
		err := guestfilestream.SendPayload(c, reader, *q.Descriptor)
		reader.CloseWithError(err)
		out := <-done
		writer.Close()
		if err != nil || out.e != nil {
			return
		}
		status = guestfilestream.Status{Command: *q.Command, State: "streamed", Descriptor: q.Descriptor, Receipt: &out.r}
	}
	if status.ValidFor(*q.Command) && ctx.Err() == nil {
		guestfilestream.WriteMetadata(c, status)
	}
}
