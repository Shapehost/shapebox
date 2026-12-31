package serviceinstall

import "context"

// pairedUpgradeReads joins two independent reads inside an existing
// observation. Both must finish before the caller can recheck or release
// the pinned directories and pidfds. A failed side cancels its peer.
// Never share an observation across a mutation or a guard boundary.
func pairedUpgradeReads[T any](ctx context.Context, left, right func(context.Context) (T, error)) ([2]T, error) {
	if upgradeReviewExpired(ctx) || left == nil || right == nil {
		return [2]T{}, ErrRecoveryRequired
	}
	step, cancel := context.WithCancel(ctx)
	defer cancel()
	read := func(f func(context.Context) (T, error)) T {
		if !upgradeReviewExpired(step) {
			v, err := f(step)
			if err == nil {
				return v
			}
		}
		cancel()
		var zero T
		return zero
	}
	done := make(chan struct{})
	var second T
	go func() {
		defer close(done)
		second = read(right)
	}()
	first := read(left)
	<-done
	if upgradeReviewExpired(step) {
		return [2]T{}, ErrRecoveryRequired
	}
	return [2]T{first, second}, nil
}
