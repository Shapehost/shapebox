//go:build linux

package guestprotocol

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// Serve owns listener and its accepted connections. On cancellation it closes
// transports, cancels child commands and waits for handlers to reap their children.
// If a kernel task cannot be reaped within two seconds, it returns a shutdown error.
func Serve(parent context.Context, listener net.Listener) error {
	return serveWithPTY(parent, listener, SweepGuestFiles, func(ctx context.Context) (ownedPTY, error) { return NewPTYManager(ctx) })
}

// jobSettings are the guest job bounds; tests shorten them.
var jobSettings = defaultJobConfig()

type ownedPTY interface {
	ptyEndpoint
	Close(context.Context) error
}

// Exactly one manager belongs to this listener lifetime, not to any connection.
// Its cleanup runs even if maintenance or connection shutdown fails.
func serveWithPTY(parent context.Context, listener net.Listener, sweep func(context.Context, time.Time) error, newManager func(context.Context) (ownedPTY, error)) error {
	return serveWithShutdown(parent, listener, sweep, newManager, nil)
}

func serveWithShutdown(parent context.Context, listener net.Listener, sweep func(context.Context, time.Time) error, newManager func(context.Context) (ownedPTY, error), support *shutdownSupport) error {
	return serveWithNetwork(parent, listener, sweep, newManager, support, nil)
}
func serveWithNetwork(parent context.Context, listener net.Listener, sweep func(context.Context, time.Time) error, newManager func(context.Context) (ownedPTY, error), support *shutdownSupport, backend networkBackend) error {
	return serveWithAndroid(parent, listener, sweep, newManager, support, backend, nil)
}
func serveWithAndroid(parent context.Context, listener net.Listener, sweep func(context.Context, time.Time) error, newManager func(context.Context) (ownedPTY, error), support *shutdownSupport, backend networkBackend, android *androidCoordinator) error {
	if backend != nil && (support == nil || !shutdownBoot.MatchString(support.boot)) {
		listener.Close()
		return errors.New("network boot identity unavailable")
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	workCtx, cancelWork := context.WithCancel(ctx)
	defer cancelWork()
	manager, err := newManager(workCtx)
	if err != nil || manager == nil {
		listener.Close()
		return errors.New("guest PTY manager unavailable")
	}
	base := func(requestCtx context.Context, req Request) Response {
		return handleWithPTY(requestCtx, req, setRealtime, HandleFile, manager)
	}
	// Long-running jobs share the listener's agent epoch and work lifetime.
	jobs := newJobManager(workCtx, manager.Epoch(), jobSettings)
	handler := func(requestCtx context.Context, req Request) Response {
		return jobs.handle(requestCtx, req, base)
	}
	if backend != nil {
		network := newNetworkCoordinator(support.boot, manager.Epoch(), backend)
		normal := handler
		handler = func(ctx context.Context, req Request) Response { return network.handle(ctx, req, normal) }
	}
	if android != nil {
		android.epoch = manager.Epoch()
		normal := handler
		handler = func(ctx context.Context, req Request) Response { return android.handle(ctx, req, normal) }
	}
	var afterReply func(Request, Response)
	var shutdown *shutdownCoordinator
	if support != nil {
		shutdown = newShutdownCoordinator(ctx, workCtx, cancelWork, manager, support)
		normal := handler
		handler = func(requestCtx context.Context, req Request) Response {
			return shutdown.handle(requestCtx, req, normal)
		}
		ordinarySweep := sweep
		sweep = func(sweepCtx context.Context, now time.Time) error {
			return shutdown.sweep(sweepCtx, now, ordinarySweep)
		}
		afterReply = shutdown.afterReply
	}
	serveErr := serveWithMaintenance(ctx, listener, handler, sweep, time.Minute, 5*time.Second, afterReply)
	cancel()
	if shutdown != nil {
		serveErr = errors.Join(serveErr, shutdown.close())
	}
	cleanupCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	// cancel() above canceled the work context, which kills every job.
	if err := jobs.close(cleanupCtx); err != nil {
		serveErr = errors.Join(serveErr, err)
	}
	if err := manager.Close(cleanupCtx); err != nil {
		return errors.Join(serveErr, errors.New("guest PTY cleanup incomplete"))
	}
	return serveErr
}

// Maintenance is serialized, starts immediately, and shares shutdown ownership
// with connection workers. Deadlines are checked between filesystem calls; an
// in-kernel filesystem operation cannot be forcibly interrupted.
func serveWithMaintenance(parent context.Context, listener net.Listener, handler func(context.Context, Request) Response, sweep func(context.Context, time.Time) error, interval, budget time.Duration, afterReply ...func(Request, Response)) error {
	if interval <= 0 || budget <= 0 {
		listener.Close()
		return errors.New("invalid guest maintenance timing")
	}

	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var mu sync.Mutex
	active := map[net.Conn]struct{}{}
	var workers sync.WaitGroup
	sweepErrors := make(chan error, 1)
	workers.Add(1)
	go func() {
		defer workers.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			if ctx.Err() != nil {
				return
			}
			sweepCtx, stop := context.WithTimeout(ctx, budget)
			err := sweep(sweepCtx, time.Now().UTC())
			// A foreground operation may hold the journal lock longer than this sweep's
			// budget. Defer maintenance; serving still checks result TTL independently.
			deferred := errors.Is(err, context.DeadlineExceeded) && errors.Is(sweepCtx.Err(), context.DeadlineExceeded)
			stop()
			if err != nil && !deferred && ctx.Err() == nil {
				sweepErrors <- errors.New("guest file maintenance failed")
				cancel()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

	slots := make(chan struct{}, 8)
	closed := make(chan struct{})
	go func() {
		<-ctx.Done()
		listener.Close()
		mu.Lock()
		for conn := range active {
			conn.Close()
		}
		mu.Unlock()
		close(closed)
	}()
	var serveErr error
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				serveErr = err
			}
			break
		}
		mu.Lock()
		if ctx.Err() != nil {
			mu.Unlock()
			conn.Close()
			break
		}
		select {
		case slots <- struct{}{}:
			active[conn] = struct{}{}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { mu.Lock(); delete(active, conn); mu.Unlock(); <-slots }()
				serveConnWithHandler(ctx, conn, handler, afterReply...)
			}()
		default:
			conn.Close()
		}
		mu.Unlock()
	}
	cancel()
	<-closed
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	select {
	case <-done:
		select {
		case err := <-sweepErrors:
			return err
		default:
		}
		return serveErr
	case <-time.After(2 * time.Second):
		return errors.New("guest workers did not stop within shutdown deadline")
	}
}
