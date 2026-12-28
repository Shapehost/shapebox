package serviceinstall

import "context"

// One synchronous writer retains the original pin across both starts.
// Service-manager exclusion is independent of the cooperative fleet lock.
type upgradeFleetWindow struct {
	pin interface {
		Intact() bool
		ClaimFleet() error
		Release() error
	}
	authority          func(context.Context) error
	lost, failed, held bool
}

func (w *upgradeFleetWindow) check(ctx context.Context) error {
	if w.lost || upgradeReviewExpired(ctx) || w.pin == nil || w.authority == nil ||
		!w.pin.Intact() || w.authority(ctx) != nil || !w.pin.Intact() || upgradeReviewExpired(ctx) {
		w.lost = true
		return ErrRecoveryRequired
	}
	return nil
}

func (w *upgradeFleetWindow) stop(ctx context.Context, stop func(context.Context) error) error {
	if w.failed || w.held || stop == nil || w.check(ctx) != nil {
		w.failed = true
		return ErrRecoveryRequired
	}
	w.failed = true
	if stop(ctx) != nil {
		return ErrRecoveryRequired
	}
	if upgradeReviewExpired(ctx) || w.pin.ClaimFleet() != nil {
		w.lost = true
		return ErrRecoveryRequired
	}
	w.held, w.failed = true, false
	return w.check(ctx)
}

// The synchronous dispatcher requests release only after identifying the
// waiting helper. A missing, repeated or late request poisons the attempt.
func (w *upgradeFleetWindow) start(ctx context.Context, dispatch func(context.Context, func(context.Context) error) error) error {
	if w.failed || !w.held || dispatch == nil || w.check(ctx) != nil {
		w.failed = true
		return ErrRecoveryRequired
	}
	w.failed = true
	active := true
	err := dispatch(ctx, func(step context.Context) error {
		if !active || !w.held || upgradeReviewExpired(ctx) || w.check(step) != nil || w.pin.Release() != nil {
			w.lost = true
			return ErrRecoveryRequired
		}
		w.held = false
		return w.check(step)
	})
	active = false
	if w.held {
		w.lost = true
		return ErrRecoveryRequired
	}
	if w.check(ctx) != nil || err != nil {
		return ErrRecoveryRequired
	}
	w.failed = false
	return nil
}
