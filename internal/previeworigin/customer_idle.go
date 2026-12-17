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

func (c *customerConnection) routeDeadline(route customerRoute) time.Time {
	started := time.Now()
	now := c.listener.now()
	s := c.listener.active.Load()
	if s == nil || s.revision != c.revision || !s.valid(now) {
		return time.Time{}
	}
	return started.Add(min(route.expires.Sub(now), s.end.Sub(now)))
}

func (c *customerConnection) closeRoute(cancel context.CancelFunc) {
	cancel()
	c.conn.NetConn().Close()
}

// Bound both checks together. The timer tears down the connection even
// when a verifier ignores cancellation and eventually reports success.
func (c *customerConnection) checkTraffic(ctx context.Context, stop context.CancelFunc, route customerRoute, authorized func(context.Context) bool) (time.Time, bool) {
	check, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	deadline, _ := check.Deadline()
	alarm := time.AfterFunc(time.Until(deadline), stop)
	valid := check.Err() == nil && authorized != nil && authorized(check) && check.Err() == nil &&
		c.checkRoute(check, route.project, route.machine, route.key, route.generation, route.authority) == nil &&
		c.listener.now().Before(route.expires)
	return deadline, alarm.Stop() && valid && time.Now().Before(deadline) && check.Err() == nil
}

// monitorIdle owns a dedicated connection until cancellation or refusal.
// The caller still checks each traffic batch separately. It supplies the
// matching attachment's cancellation function and current authority check.
// Callbacks must return in bounded time for the monitor to join.
// The timer does not wait for them before cancelling the attachment.
// Close the transport directly: a TLS close alert can block behind a write.
func (c *customerConnection) monitorIdle(parent context.Context, route customerRoute, authorized func(context.Context) bool, cancel context.CancelFunc) {
	c.monitorRoute(parent, route, authorized, cancel, nil)
}

// Start the traffic workers only after the first complete idle check.
// Keep its original deadline for the next check.
func (c *customerConnection) monitorRoute(parent context.Context, route customerRoute, authorized func(context.Context) bool, cancel context.CancelFunc, ready func()) {
	ctx, stop := context.WithDeadline(parent, c.routeDeadline(route))
	closed := make(chan struct{})
	context.AfterFunc(ctx, func() {
		c.closeRoute(cancel)
		close(closed)
	})
	defer func() { stop(); <-closed }()
	// Budget the check and the interval together. Cancellation and the
	// deadline close the transport even if a database call stalls.
	for ctx.Err() == nil {
		deadline, valid := c.checkTraffic(ctx, stop, route, authorized)
		if !valid {
			return
		}
		if ready != nil {
			ready()
			ready = nil
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(deadline)):
		}
	}
}
