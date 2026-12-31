//go:build linux && integration && ins01vm && ins01cycle

package serviceinstall

import (
	"context"
	"crypto/ed25519"
)

// The claim creates its own cancelable child. Mark just this invocation,
// pin the first callback's context and compare it with the returned claim.
// Both callbacks are synchronous. Neither can extend the receipt watch.
type ins01JournalWatch struct {
	receipt, forward, bound context.Context
}

type ins01JournalKey struct{}

func (w *ins01JournalWatch) accepts(step context.Context) bool {
	if w == nil || w.forward == nil || w.receipt == nil || step == nil || step.Value(ins01JournalKey{}) != w ||
		step.Done() == nil || step.Done() == w.forward.Done() ||
		upgradeReviewExpired(w.receipt) || upgradeReviewExpired(w.forward) || upgradeReviewExpired(step) {
		return false
	}
	until, ok := step.Deadline()
	end, pinned := w.forward.Deadline()
	if !ok || !pinned || !until.Equal(end) {
		return false
	}
	if w.bound == nil {
		w.bound = step
	}
	return step == w.bound
}

// The default rehearsal spends only the transport attempt. The explicit
// retained-intent mode binds a separate permission. Both paths take the
// exact lifetime context and still do all I/O under the shorter receipt
// watch. No executable, issuer challenge or connection is supplied here.
func (j *ins01JournalReview) spend(ctx context.Context, r writerIntentReservation, v writerIntentTransport, permit writerJournalPermit, channels writerJournalChannels, inputs writerJournalSource, key ed25519.PrivateKey) string {
	l := r.life
	if l == nil || v.sample == nil || v.review.input.protected == nil || upgradeReviewExpired(ctx) {
		return "claim-input"
	}
	watch := &ins01JournalWatch{receipt: ctx, forward: l.forward}
	prepared := context.WithValue(l.forward, ins01JournalKey{}, watch)
	trial := reviewedINS01Retention(ctx)
	if trial != nil {
		prepared = trial.prepare(prepared)
	}
	checked := v
	checked.review.input.protected = func(step context.Context) error {
		if !watch.accepts(step) || v.review.input.protected(l.forward) != nil || !watch.accepts(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	sampled := false
	checked.sample = func(step context.Context) (restoredFleetSource, error) {
		if !watch.accepts(step) {
			return restoredFleetSource{}, ErrRecoveryRequired
		}
		source, err := v.sample(l.forward)
		if err != nil || !watch.accepts(step) {
			return restoredFleetSource{}, ErrRecoveryRequired
		}
		sampled = true
		return source, nil
	}
	claim, err := permit.claim(prepared, r, checked, j.dir, channels)
	if err != nil || claim == nil {
		return "claim-refused"
	}
	active := sampled && watch.bound == claim.ctx && watch.accepts(claim.ctx) &&
		claim.held() && r.holds(l.forward, v) && l.waitedAt.IsZero()
	why := "claim-source"
	if active {
		if trial != nil {
			why = trial.publish(ctx, claim, inputs, key)
		} else if inputs.verify(ctx, claim.ctx, claim.transport, permit, claim.ticket) == nil &&
			permit.pins.checkedSlot(r, v, j.dir, channels) == claim.slot {
			why = ""
		}
	}
	verified := why == "" && watch.accepts(claim.ctx) && claim.held() && l.intact(ctx) == nil
	claim.finish()
	if !active || claim.ctx.Err() != context.Canceled || !l.started || l.running ||
		!r.holds(l.forward, v) || l.intact(ctx) != nil || upgradeReviewExpired(ctx) {
		return "claim-retirement"
	}
	if !verified {
		if why != "" {
			return why
		}
		return "claim-source"
	}

	// All contenders must stop before a source callback. The probe also
	// lacks an executable, so even a broken latch cannot start a child.
	reached := false
	other := v
	other.review.input.protected = func(context.Context) error {
		reached = true
		return ErrRecoveryRequired
	}
	copyOf := r
	again, err := permit.claim(prepared, copyOf, other, j.dir, channels)
	if again != nil {
		again.finish()
		return "claim-repeated"
	}
	if err != ErrRecoveryRequired || permit.compare(copyOf, other, j.dir, channels) != ErrRecoveryRequired ||
		copyOf.exchange(nil, other) != ErrRecoveryRequired || reached || !l.started || l.running || !l.waitedAt.IsZero() ||
		!r.holds(l.forward, v) || upgradeReviewExpired(ctx) {
		return "claim-replay"
	}
	return ""
}
