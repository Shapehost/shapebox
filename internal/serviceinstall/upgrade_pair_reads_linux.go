package serviceinstall

import "context"

// pairedUpgradeReads joins two independent reads inside an existing
// observation. Both must finish before the caller can recheck or release
// the pinned directories and pidfds. A failed side cancels its peer.
// Never share an observation across a mutation or a guard boundary.
func pairedUpgradeReads[A, B any](ctx context.Context, left func(context.Context) (A, error), right func(context.Context) (B, error)) (A, B, error) {
	var zeroA A
	var zeroB B
	if upgradeReviewExpired(ctx) || left == nil || right == nil {
		return zeroA, zeroB, ErrRecoveryRequired
	}
	step, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	var second B
	go func() {
		defer close(done)
		if !upgradeReviewExpired(step) {
			var err error
			second, err = right(step)
			if err == nil {
				return
			}
		}
		cancel()
	}()
	var first A
	if !upgradeReviewExpired(step) {
		var err error
		first, err = left(step)
		if err != nil {
			cancel()
		}
	}
	<-done
	if upgradeReviewExpired(step) {
		return zeroA, zeroB, ErrRecoveryRequired
	}
	return first, second, nil
}
