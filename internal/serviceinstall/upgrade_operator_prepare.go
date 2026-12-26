//go:build linux || darwin

package serviceinstall

import (
	"context"
	"os"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// PrepareRetention binds the one-use ServeUpgradeOperator callback before
// registration. The caller owns dir until the exchange ends. An existing
// record, even from an uncertain publication, requires separate review.
func (c OperatorPinClient) PrepareRetention(ctx context.Context, dir *os.File, reviewed upgradegrant.RollbackHeartbeatRegistration) (func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error, error) {
	if upgradeReviewExpired(ctx) || c.Open == nil || dir == nil || !reviewed.Valid() || c.Node != reviewed.Node || c.Plan != reviewed.Binding.PlanSHA256 {
		return nil, ErrRecoveryRequired
	}
	until := time.Now().Add(180 * time.Second)
	if reviewed.Expires.Before(until) {
		until = reviewed.Expires
	}
	if end, ok := ctx.Deadline(); ok && end.Before(until) {
		until = end
	}
	initial, err := retirementOpened(dir, true)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	ready := func() bool {
		var st unix.Stat_t
		if unix.Fstatat(int(dir.Fd()), c.Plan+".confirmation", &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return false
		}
		current, err := retirementOpened(dir, true)
		now := time.Now()
		return err == nil && current == initial && !upgradeReviewExpired(ctx) && !now.Before(reviewed.RollbackIntent) && now.Before(until)
	}
	if !ready() {
		return nil, ErrRecoveryRequired
	}
	archive := c.Archive(dir)
	var used atomic.Bool
	return func(step context.Context, confirmation upgradegrant.RollbackHeartbeatConfirmation) error {
		if !used.CompareAndSwap(false, true) || upgradeReviewExpired(step) || !confirmation.Matches(reviewed, confirmation.Invocation) || !ready() {
			return ErrRecoveryRequired
		}
		write, cancel := context.WithDeadline(step, until)
		defer cancel()
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		if archive.Retain(write, confirmation) != nil || upgradeReviewExpired(ctx) || upgradeReviewExpired(write) {
			return ErrRecoveryRequired
		}
		return nil
	}, nil
}
