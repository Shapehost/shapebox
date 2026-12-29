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
func (w *upgradeFleetWindow) start(ctx context.Context, live func(context.Context) bool, dispatch func(context.Context, func(context.Context) error) error) error {
	// The owner callback may block. Repeat supervision after it returns,
	// including immediately before dropping the installer-held lock.
	checked := func(step context.Context) bool {
		if live == nil || !live(step) || w.check(step) != nil || !live(step) || upgradeReviewExpired(step) {
			w.lost = true
			return false
		}
		return true
	}
	if w.failed || !w.held || dispatch == nil || !checked(ctx) {
		w.failed = true
		return ErrRecoveryRequired
	}
	w.failed = true
	active := true
	err := dispatch(ctx, func(step context.Context) error {
		if !active || !w.held || upgradeReviewExpired(ctx) || !checked(step) || w.pin.Release() != nil {
			w.lost = true
			return ErrRecoveryRequired
		}
		w.held = false
		if !checked(step) {
			return ErrRecoveryRequired
		}
		return nil
	})
	active = false
	if w.held {
		w.lost = true
		return ErrRecoveryRequired
	}
	if !checked(ctx) || err != nil {
		return ErrRecoveryRequired
	}
	w.failed = false
	return nil
}
