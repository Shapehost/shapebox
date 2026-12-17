package serviceinstall

import (
	"context"
	"time"
)

// A control belongs to one synchronous forward attempt. The caller must
// independently exclude competing writers throughout. Neither the kernel
// request bit nor the retained journal identifies the writer.
type upgradeFreezerControl struct {
	state  func() (bool, bool, error)
	write  func(bool) error
	verify func(context.Context) error
	// The installed binding adds the last DATA, intent and grant check
	// after potentially blocking ownership observations.
	barrier                func(context.Context, bool) error
	used, armed, confirmed bool
}

func (c *upgradeFreezerControl) window() upgradeFreezeWindow {
	return upgradeFreezeWindow{control: c, freeze: c.freeze, owner: c.owner, thaw: c.thaw}
}

func (c *upgradeFreezerControl) observe(ctx context.Context, request bool) (bool, error) {
	if c == nil || c.state == nil || c.verify == nil || c.write == nil || upgradeReviewExpired(ctx) || c.verify(ctx) != nil || upgradeReviewExpired(ctx) {
		return false, ErrRecoveryRequired
	}
	got, frozen, err := c.state()
	if err != nil || got != request || upgradeReviewExpired(ctx) || c.verify(ctx) != nil || upgradeReviewExpired(ctx) {
		return false, ErrRecoveryRequired
	}
	return frozen, nil
}

// A successful write sets the request synchronously. Only the event may lag.
func (c *upgradeFreezerControl) wait(ctx context.Context, want bool) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		frozen, err := c.observe(ctx, want)
		if err != nil {
			return ErrRecoveryRequired
		}
		if frozen == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return ErrRecoveryRequired
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// A callback may block while the kernel state changes. Read the
// request again after the last external callback and journal comparison.
func (c *upgradeFreezerControl) ready(ctx context.Context, freeze bool) bool {
	if c.barrier != nil && c.barrier(ctx, freeze) != nil || upgradeReviewExpired(ctx) {
		return false
	}
	request, frozen, err := c.state()
	return err == nil && request != freeze && (!freeze || !frozen) && !upgradeReviewExpired(ctx)
}

func (c *upgradeFreezerControl) freeze(ctx context.Context) error {
	if c == nil || c.used {
		return ErrRecoveryRequired
	}
	c.used = true
	frozen, err := c.observe(ctx, false)
	if err != nil || frozen || !c.ready(ctx, true) {
		return ErrRecoveryRequired
	}
	// Even a write returning an error may have installed the request.
	c.armed = true
	if c.write(true) != nil {
		return ErrRecoveryRequired
	}
	return c.wait(ctx, true)
}

func (c *upgradeFreezerControl) owner(ctx context.Context) error {
	if c == nil || !c.armed || c.confirmed {
		return ErrRecoveryRequired
	}
	// The request may still be pending on a canceled or failed freeze.
	if _, err := c.observe(ctx, true); err != nil {
		return ErrRecoveryRequired
	}
	c.confirmed = true
	return nil
}

func (c *upgradeFreezerControl) thaw(ctx context.Context) error {
	if c == nil || !c.armed || !c.confirmed {
		return ErrRecoveryRequired
	}
	c.armed = false
	if _, err := c.observe(ctx, true); err != nil || !c.ready(ctx, false) || c.write(false) != nil {
		return ErrRecoveryRequired
	}
	return c.wait(ctx, false)
}
