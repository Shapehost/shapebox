package previeworigin

import (
	"context"
	"net"
	"sync"
)

// serveDedicated owns both ends of a single admitted, full-duplex stream.
// The caller supplies an already verified handshake and route, independent
// attachment authorization safe for concurrent calls, and an interruptible
// guest transport. Do not pass a multiplexed connection or unframed HTTP.
// Either direction ending retires the whole stream. The caller still owns
// the relay close acknowledgement and release of the attachment lease.
func (c *customerConnection) serveDedicated(parent context.Context, route customerRoute, authorized func(context.Context) bool, cancel context.CancelFunc, guest net.Conn) {
	ctx, stop := context.WithCancel(parent)
	// The peer can observe EOF as soon as either transport closes.
	// Retire the attachment synchronously before making that visible.
	abort := func() {
		cancel()
		stop()
	}
	defer stop()
	closed := make(chan struct{})
	context.AfterFunc(ctx, func() {
		defer close(closed)
		cancel()
		guest.Close()
	})

	var workers sync.WaitGroup
	c.monitorRoute(ctx, route, authorized, abort, func() {
		workers.Go(func() {
			defer abort()
			for ctx.Err() == nil {
				if _, err := c.forwardRequestBatch(ctx, route, authorized, abort, guest); err != nil {
					return
				}
			}
		})
		workers.Go(func() {
			defer abort()
			for ctx.Err() == nil {
				if _, err := c.forwardBatch(ctx, route, authorized, abort, guest); err != nil {
					return
				}
			}
		})
	})
	workers.Wait()
	<-closed
}
