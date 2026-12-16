package previeworigin

import (
	"context"
	"time"
)

// customerRoute is supplied by the gateway after admission. The deadline
// must be the earliest proof, session or attachment expiry. This monitor
// never extends it, even when a check returns a newer lease.
type customerRoute struct {
	project, machine, key, authority string
	generation                       int64
	expires                          time.Time
}

// monitorIdle owns a dedicated connection until cancellation or refusal.
// The caller still checks each traffic batch separately. It supplies the
// matching attachment's cancellation function and current authority check.
// Callbacks must return in bounded time for the monitor to join.
// The timer does not wait for them before cancelling the attachment.
// Close the transport directly: a TLS close alert can block behind a write.
func (c *customerConnection) monitorIdle(parent context.Context, route customerRoute, authorized func(context.Context) bool, cancel context.CancelFunc) {
	started := time.Now()
	now := c.listener.now()
	s := c.listener.active.Load()
	remaining := route.expires.Sub(now)
	if s == nil || s.revision != c.revision || !s.valid(now) || remaining <= 0 || authorized == nil {
		cancel()
		c.conn.NetConn().Close()
		return
	}
	ctx, stop := context.WithDeadline(parent, started.Add(min(remaining, s.end.Sub(now))))
	closed := make(chan struct{})
	context.AfterFunc(ctx, func() {
		cancel()
		c.conn.NetConn().Close()
		close(closed)
	})
	defer func() { stop(); <-closed }()
	// Budget the check and the interval together. Cancellation and the
	// deadline close the transport even if a database call stalls.
	for ctx.Err() == nil {
		start := time.Now()
		deadline := start.Add(500 * time.Millisecond)
		alarm := time.AfterFunc(time.Until(deadline), stop)
		valid := authorized(ctx) && ctx.Err() == nil && c.checkRoute(route.project, route.machine, route.key, route.generation, route.authority) == nil
		if !alarm.Stop() || !valid || !time.Now().Before(deadline) || !c.listener.now().Before(route.expires) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(deadline)):
		}
	}
}
