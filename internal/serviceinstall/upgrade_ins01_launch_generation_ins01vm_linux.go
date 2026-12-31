//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

// The installed rollback supervisor, its installer child and the independent
// observer can all request a fresh generation during the same stopped window.
// The helper admits one smoke request. Serialize only our own reads. Do not
// retry a refused request, reuse an observation or extend a caller's deadline.
type ins01GenerationKey struct{}
type ins01GenerationPin struct{ dev, ino uint64 }

func ins01GenerationContext(ctx context.Context) (context.Context, error) {
	if !INS01RollbackPair {
		return ctx, nil
	}
	if upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	dir, err := ins01PrivateDir(ins01HealthPath)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	st, ok := ownerDirectoryStamp(dir)
	if dir.Close() != nil || !ok || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	return context.WithValue(ctx, ins01GenerationKey{}, ins01GenerationPin{st.Dev, st.Ino}), nil
}

func runningHelperGeneration(ctx context.Context, pid int) (hostruntime.GenerationObservation, error) {
	var got hostruntime.GenerationObservation
	err := withUpgradeSample(ctx, func() error {
		var e error
		got, e = sampleHelperGeneration(ctx, pid)
		return e
	})
	if err != nil {
		return hostruntime.GenerationObservation{}, err
	}
	return got, nil
}

// Verifying the delegated generation starts systemctl in the helper's
// supervisor cgroup. Keep the harness's requests disjoint from its strict
// single-process samples. Every cgroup check still executes exactly once,
// under the original deadline, and any unexpected member is fatal.
func withUpgradeSample(ctx context.Context, sample func() error) error {
	if !INS01RollbackPair || ctx == nil || ctx.Value(ins01GenerationKey{}) == nil {
		return sample()
	}
	return ins01PinnedSample(ctx, ins01PrivateDir, sample)
}

func ins01PinnedSample(ctx context.Context, open func(string) (*os.File, error), sample func() error) error {
	if upgradeReviewExpired(ctx) || open == nil || sample == nil {
		return ErrRecoveryRequired
	}
	pin, ok := ctx.Value(ins01GenerationKey{}).(ins01GenerationPin)
	if !ok || pin.dev == 0 || pin.ino == 0 {
		return ErrRecoveryRequired
	}
	dir, err := open(ins01HealthPath)
	if err != nil {
		return ErrRecoveryRequired
	}
	return pin.read(ctx, dir, sample)
}

// Each reader owns a separate, close-on-exec directory description. Closing
// it releases only this reader's advisory lock. The evidence directory stays
// empty until the child publishes health. Its contents have separate checks.
func (pin ins01GenerationPin) read(ctx context.Context, dir *os.File, sample func() error) (result error) {
	if dir == nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if dir.Close() != nil || upgradeReviewExpired(ctx) {
			result = ErrRecoveryRequired
		}
	}()
	same := func() bool {
		st, ok := ownerDirectoryStamp(dir)
		return ok && st.Dev == pin.dev && st.Ino == pin.ino
	}
	if sample == nil || upgradeReviewExpired(ctx) || !same() {
		return ErrRecoveryRequired
	}
	if _, ok := ctx.Deadline(); !ok {
		return ErrRecoveryRequired
	}
	for !upgradeReviewExpired(ctx) {
		switch unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) {
		case nil:
			if !same() || upgradeReviewExpired(ctx) || sample() != nil || !same() {
				return ErrRecoveryRequired
			}
			return nil
		case unix.EWOULDBLOCK:
			select {
			case <-ctx.Done():
				return ErrRecoveryRequired
			case <-time.After(5 * time.Millisecond):
			}
		default:
			return ErrRecoveryRequired
		}
	}
	return ErrRecoveryRequired
}
