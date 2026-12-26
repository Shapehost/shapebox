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

func (w *upgradeFleetWindow) start(ctx context.Context, start func(context.Context) error) error {
	if w.failed || !w.held || start == nil || w.check(ctx) != nil {
		w.failed = true
		return ErrRecoveryRequired
	}
	// A failed command bars retry but still permits checking authority
	// to record failure of a dispatched source restart.
	w.failed = true
	if w.pin.Release() != nil || upgradeReviewExpired(ctx) {
		w.lost = true
		return ErrRecoveryRequired
	}
	w.held = false
	// Release can itself take time. A supervisor lost during that call
	// must prevent dispatch, including on the restored source path.
	if w.check(ctx) != nil {
		return ErrRecoveryRequired
	}
	err := start(ctx)
	if w.check(ctx) != nil || err != nil {
		return ErrRecoveryRequired
	}
	w.failed = false
	return nil
}
