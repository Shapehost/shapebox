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
	return serveWithMaintenance(parent, listener, HandleContext, SweepGuestFiles, time.Minute, 5*time.Second)
}

// Maintenance is serialized, starts immediately, and shares shutdown ownership
// with connection workers. Deadlines are checked between filesystem calls; an
// in-kernel filesystem operation cannot be forcibly interrupted.
func serveWithMaintenance(parent context.Context, listener net.Listener, handler func(context.Context, Request) Response, sweep func(context.Context, time.Time) error, interval, budget time.Duration) error {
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
				serveConnWithHandler(ctx, conn, handler)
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
