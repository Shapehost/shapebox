package serviceinstall

import (
	"context"
	"time"
)

// Include elapsed time through the final walk without making another
// callback after comparing the journal. Start before sampling so the
// duration conservatively includes any delay inside the clock.
type upgradeReviewClock struct {
	clock                   func() time.Time
	sampled, wall, estimate time.Time
}

func (c *upgradeReviewClock) sample() time.Time {
	start := time.Now()
	now := c.clock().Round(0)
	if now.Before(c.wall) {
		return time.Time{}
	}
	// Observations need the actual supplied timestamp. Only the deadline
	// check uses the latest possible finish implied by any earlier sample.
	estimate := now
	if !c.sampled.IsZero() {
		if elapsed := c.estimate.Add(start.Sub(c.sampled)); elapsed.After(now) {
			estimate = elapsed
		}
	}
	c.sampled, c.wall, c.estimate = start, now, estimate
	return now
}

func (c *upgradeReviewClock) check(ctx context.Context, grant, certificate time.Time) error {
	finish := c.estimate.Add(time.Since(c.sampled))
	if c.sampled.IsZero() || !finish.Before(grant) || certificate.Before(finish.Add(30*time.Minute)) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}
