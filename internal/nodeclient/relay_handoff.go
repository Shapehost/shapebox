package nodeclient

import (
	"bytes"
	"context"
	"sync"
	"time"
)

// Relay connections hand over across certificate rotation make-before-break.
// When the local certificate changes, a relay connection keeps serving and asks
// its supervisor for a successor dialed with the new certificate. Once the
// successor is connected (and therefore current at the control plane), the old
// connection drains: it finishes the requests and streams it already carries
// and closes after it has been idle for a short grace period, or at the drain
// bound. Rotate acknowledges the new certificate, which retires the old one,
// only after every connected relay has handed over, or at the drain bound,
// which is well inside the control plane's five-minute rotation overlap.
const (
	relayDrainGrace   = time.Second
	relayDrainPoll    = 100 * time.Millisecond
	relayHandoffWait  = 10 * time.Second
	relayHandoffBound = 2 * time.Minute
)

// relayLink connects one relay connection attempt to its supervisor.
type relayLink struct {
	// connected registers the established connection and its certificate.
	connected func(cert []byte)
	// successor asks for a replacement after the local certificate changed.
	successor func()
	// drain is closed once a successor is connected.
	drain <-chan struct{}
}

// up registers the established connection; the zero link ignores it.
func (l relayLink) up(cert []byte) {
	if l.connected != nil {
		l.connected(cert)
	}
}

type relayRun struct {
	connected, successor, drain, exited chan struct{}
	connectedOnce, successorOnce        sync.Once
	drainOnce                           sync.Once
	err                                 error
}

func (r *relayRun) startDrain() { r.drainOnce.Do(func() { close(r.drain) }) }

// relayHandoff tracks connected relay runs for the rotation acknowledgement
// gate. Zero durations select the defaults; tests shorten them.
type relayHandoff struct {
	mu        sync.Mutex
	live      map[*relayRun][]byte
	since     time.Time
	sinceCert []byte

	wait, bound, grace time.Duration
}

func (h *relayHandoff) durations() (wait, bound, grace time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	wait, bound, grace = h.wait, h.bound, h.grace
	if wait == 0 {
		wait = relayHandoffWait
	}
	if bound == 0 {
		bound = relayHandoffBound
	}
	if grace == 0 {
		grace = relayDrainGrace
	}
	return
}
func (h *relayHandoff) connect(r *relayRun, cert []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.live == nil {
		h.live = map[*relayRun][]byte{}
	}
	h.live[r] = append([]byte(nil), cert...)
}
func (h *relayHandoff) forget(r *relayRun) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.live, r)
}

// handedOver reports whether no connected relay still uses a certificate
// other than cert. It waits up to the handoff wait for draining connections,
// and reports true once the drain bound has passed since the first deferral.
func (h *relayHandoff) handedOver(ctx context.Context, cert []byte) bool {
	wait, bound, _ := h.durations()
	h.mu.Lock()
	now := time.Now()
	if h.since.IsZero() || !bytes.Equal(h.sinceCert, cert) {
		h.since, h.sinceCert = now, append([]byte(nil), cert...)
	}
	limit := h.since.Add(bound)
	h.mu.Unlock()
	stop := now.Add(wait)
	for {
		h.mu.Lock()
		ready := true
		for _, c := range h.live {
			if !bytes.Equal(c, cert) {
				ready = false
				break
			}
		}
		if ready || !time.Now().Before(limit) {
			h.since, h.sinceCert = time.Time{}, nil
			h.mu.Unlock()
			return true
		}
		h.mu.Unlock()
		if !time.Now().Before(stop) {
			return false
		}
		t := time.NewTimer(relayDrainPoll)
		select {
		case <-ctx.Done():
			t.Stop()
			return false
		case <-t.C:
		}
	}
}

// runRelay supervises one relay kind. Each attempt dials once and serves until
// it fails or drains. A connected attempt whose certificate went stale keeps
// serving while the supervisor dials its successor; it drains once the
// successor connects. Only failures of the current attempt are reported.
func (c *Client) runRelay(ctx context.Context, attempt func(context.Context, relayLink) error, onRetry func()) {
	var wg sync.WaitGroup
	defer wg.Wait()
	var serving *relayRun
	for ctx.Err() == nil {
		run := c.startRelay(ctx, &wg, attempt)
		select {
		case <-run.connected:
		case <-run.exited:
		case <-ctx.Done():
			return
		}
		select {
		case <-run.connected:
			if serving != nil {
				serving.startDrain()
				serving = nil
			}
			select {
			case <-run.successor:
				serving = run
				continue
			case <-run.exited:
			case <-ctx.Done():
				return
			}
		default:
		}
		if run.err != nil && ctx.Err() == nil && onRetry != nil {
			onRetry()
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
func (c *Client) startRelay(ctx context.Context, wg *sync.WaitGroup, attempt func(context.Context, relayLink) error) *relayRun {
	run := &relayRun{connected: make(chan struct{}), successor: make(chan struct{}), drain: make(chan struct{}), exited: make(chan struct{})}
	link := relayLink{
		connected: func(cert []byte) {
			c.relays.connect(run, cert)
			run.connectedOnce.Do(func() { close(run.connected) })
		},
		successor: func() { run.successorOnce.Do(func() { close(run.successor) }) },
		drain:     run.drain,
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(run.exited)
		defer c.relays.forget(run)
		run.err = attempt(ctx, link)
	}()
	return run
}

// watchRelayIdentity replaces the old cancel-on-rotation monitor. A changed
// node identity still cancels at once; a changed certificate for the same node
// requests a successor and keeps this connection serving. Each check is a short
// c.mu snapshot: no lifecycle, identity, heartbeat or qualification work holds
// c.mu across slow calls, so a check is never delayed by one.
func (c *Client) watchRelayIdentity(ctx context.Context, link relayLink, node string, cert []byte, cancel func()) (wait func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				c.mu.Lock()
				sameNode := node == c.state.NodeID
				sameCert := bytes.Equal(cert, c.state.CertificatePEM)
				c.mu.Unlock()
				if !sameNode {
					cancel()
					return
				}
				if !sameCert && link.successor != nil {
					link.successor()
				}
			}
		}
	}()
	return func() { <-done }
}

// watchRelayDrain stops a connection after its successor connected and it has
// been idle for the grace period, or at the handoff bound.
func (c *Client) watchRelayDrain(ctx context.Context, link relayLink, idle func() bool, stop func()) (wait func()) {
	done := make(chan struct{})
	_, bound, grace := c.relays.durations()
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			return
		case <-link.drain:
		}
		limit := time.Now().Add(bound)
		var quiet time.Time
		t := time.NewTicker(relayDrainPoll)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			now := time.Now()
			if !now.Before(limit) {
				stop()
				return
			}
			if !idle() {
				quiet = time.Time{}
				continue
			}
			if quiet.IsZero() {
				quiet = now
			}
			if now.Sub(quiet) >= grace {
				stop()
				return
			}
		}
	}()
	return func() { <-done }
}
