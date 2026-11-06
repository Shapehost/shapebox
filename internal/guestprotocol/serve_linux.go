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
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var mu sync.Mutex
	active := map[net.Conn]struct{}{}
	var workers sync.WaitGroup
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
				ServeConnContext(ctx, conn)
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
		return serveErr
	case <-time.After(2 * time.Second):
		return errors.New("guest workers did not stop within shutdown deadline")
	}
}
