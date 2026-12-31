package serviceinstall

import (
	"context"
	"os"
)

// The journal decision and the comparison probe contend for one lifetime.
// This parent-side claim has no executable, stage handler or custody client.
type writerJournalClaim struct {
	reservation writerIntentReservation
	transport   writerIntentTransport
	permit      writerJournalPermit
	ticket      []byte
	binding     string
	slot        string
	ctx         context.Context
	cancel      context.CancelFunc
	stop        func() bool
}

// Authenticate the public decision independently of any earlier comparison.
// Spend the attempt before calling the external owner, preparing endpoints
// or sampling the source. Even a refused attempt cannot become a probe.
func (p writerJournalPermit) claim(step context.Context, r writerIntentReservation, v writerIntentTransport,
	dir *os.File, channels writerJournalChannels) (*writerJournalClaim, error) {
	l := r.life
	if l == nil || l.lease == nil {
		return nil, ErrRecoveryRequired
	}
	c := &writerJournalClaim{reservation: r, transport: v, permit: p, ctx: step}
	if step != nil {
		c.ticket, c.binding, c.slot = p.ticket(step, v), v.binding(step), p.pins.slot(v)
	}
	l.mu.Lock()
	if l.started || l.running || !l.live() || l.scope.intent == (writerIntentPermit{}) {
		l.mu.Unlock()
		return nil, ErrRecoveryRequired
	}
	l.started = true
	if len(c.ticket) == 0 || c.binding == "" || c.slot == "" || !c.occupiedLocked() {
		l.mu.Unlock()
		return nil, ErrRecoveryRequired
	}
	l.running = true
	l.mu.Unlock()

	// Preserve the caller's custody values and exact forward deadline.
	// Retiring this claim must leave the parent able to inspect after reap.
	c.ctx, c.cancel = context.WithCancel(step)
	c.stop = context.AfterFunc(l.forward, c.cancel)
	accepted := false
	defer func() {
		if !accepted {
			c.finish()
		}
	}()
	if p.pins.checkedSlot(r, v, dir, channels) != c.slot || !c.intact() ||
		p.pins.checkedSlot(r, v, dir, channels) != c.slot || !p.matches(c.ctx, v, c.ticket) || !c.held() {
		return nil, ErrRecoveryRequired
	}
	accepted = true
	return c, nil
}

// Caller holds the lifetime mutex. Keep the order used by reserveLaunch.
// Neither the owner check nor the source sampler runs under the lease lock.
func (c *writerJournalClaim) occupiedLocked() bool {
	l, v := c.reservation.life, c.transport
	p := l.lease
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.self == p && p.active == l && p.scope == l.scope && v.scope == l.scope && p.lost == l.lost && v.lost == l.lost &&
		v.owner != nil && p.owner != nil && v.owner.Done() == p.owner.Done() &&
		p.occupied != nil && p.occupied == v.pin.occupied && p.occupied.Load() &&
		p.attempt.commitment() == c.slot && p.intactLocked() &&
		!upgradeReviewExpired(c.ctx) && !upgradeReviewExpired(l.forward)
}

func (c *writerJournalClaim) held() bool {
	l := c.reservation.life
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.started && l.running && l.live() && c.occupiedLocked()
}

// The occupied slot stays fixed across publication. The caller checks the
// archive's full initial stamp before publication and its contents after.
func (c *writerJournalClaim) intact() bool {
	r, v := c.reservation, c.transport
	l := r.life
	if !c.held() || !r.holds(l.forward, v) || l.intact(l.forward) != nil ||
		!v.intact(c.ctx, c.binding) || l.intact(l.forward) != nil ||
		!c.permit.matches(c.ctx, v, c.ticket) || !r.holds(l.forward, v) || !c.held() {
		c.cancel()
		return false
	}
	return true
}

// Only the claimant ends the running interval, after any child is reaped.
// Neither the permanent started latch nor the occupied slot is cleared.
func (c *writerJournalClaim) finish() {
	c.stop()
	c.cancel()
	l := c.reservation.life
	l.mu.Lock()
	l.running = false
	l.mu.Unlock()
}
