package previeworigin

import (
	"context"
	"io"
	"time"
)

// forwardBatch reads one bounded guest response batch on a dedicated
// connection. Keep monitorIdle running independently, including while I/O
// blocks. The parent must include attachment cancellation, and cancel must
// interrupt guest reads. Only a fresh attachment AND binding decision lets
// pending bytes reach TLS. Like monitorIdle, verifiers must eventually return.
func (c *customerConnection) forwardBatch(parent context.Context, route customerRoute, authorized func(context.Context) bool, cancel context.CancelFunc, guest io.Reader) (written int, err error) {
	deadline := c.routeDeadline(route)
	ctx, stop := context.WithDeadline(parent, deadline)
	closed := make(chan struct{})
	disarm := context.AfterFunc(ctx, func() {
		c.closeRoute(cancel)
		close(closed)
	})
	defer func() {
		if err == nil && ctx.Err() == nil && disarm() {
			stop()
			return
		}
		stop()
		<-closed
		if err == nil {
			err = ErrInvalid
		}
	}()

	if ctx.Err() != nil || authorized == nil {
		return 0, ErrInvalid
	}
	var pending [32 << 10]byte
	n, readErr := guest.Read(pending[:])
	if n == 0 {
		if readErr == nil {
			readErr = io.ErrNoProgress
		}
		return 0, readErr
	}
	defer clear(pending[:n])
	if _, valid := c.checkTraffic(ctx, stop, route, authorized); !valid || !time.Now().Before(deadline) {
		return 0, ErrInvalid
	}
	written, err = c.conn.Write(pending[:n])
	if err != nil {
		return written, err
	}
	if written != n {
		return written, io.ErrShortWrite
	}
	return written, readErr
}
