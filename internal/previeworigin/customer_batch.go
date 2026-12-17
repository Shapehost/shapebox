package previeworigin

import (
	"context"
	"io"
	"time"
)

// forwardBatch sends one guest response batch over dedicated TLS.
func (c *customerConnection) forwardBatch(parent context.Context, route customerRoute, authorized func(context.Context) bool, cancel context.CancelFunc, guest io.Reader) (int, error) {
	return c.copyBatch(parent, route, authorized, cancel, c.conn, guest)
}

// forwardRequestBatch is for an already admitted, dedicated stream. The
// caller handles HTTP framing and admission before handing over the stream.
func (c *customerConnection) forwardRequestBatch(parent context.Context, route customerRoute, authorized func(context.Context) bool, cancel context.CancelFunc, guest io.Writer) (int, error) {
	return c.copyBatch(parent, route, authorized, cancel, guest, c.conn)
}

// Keep monitorIdle running independently, including while I/O blocks.
// The parent must include attachment cancellation, and cancel must
// interrupt guest reads and writes. Recheck attachment and binding after
// reading each batch. Like monitorIdle, verifiers must eventually return.
func (c *customerConnection) copyBatch(parent context.Context, route customerRoute, authorized func(context.Context) bool, cancel context.CancelFunc, dst io.Writer, src io.Reader) (written int, err error) {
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
	n, readErr := src.Read(pending[:])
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
	written, err = dst.Write(pending[:n])
	if err != nil {
		return written, err
	}
	if written != n {
		return written, io.ErrShortWrite
	}
	return written, readErr
}
