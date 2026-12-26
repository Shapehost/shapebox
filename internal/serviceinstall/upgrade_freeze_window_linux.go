package serviceinstall

import (
	"context"
	"errors"
	"os"
	"time"
)

// upgradeFreezeWindow describes the forward transition after admission_closed.
// It must never be reconstructed from an interrupted journal. The caller
// holds DATA and exclusive freezer control throughout. check requires closed
// admission, the original thawed helper and current authority. intent must
// durably bind those pins to this attempt before the first possible write.
type upgradeFreezeWindow struct {
	closed        *freezePrefix
	control       *upgradeFreezerControl
	check, intent func(context.Context) error
	// freeze waits for the event. inventory runs only while frozen.
	freeze, inventory func(context.Context) error
	// owner verifies the original lock, intent, process and pinned group even
	// when the request outcome is unknown. thaw clears only that request and
	// verifies the entire original hierarchy is thawed before returning.
	owner, thaw func(context.Context) error
	// The binding drain and fresh generation and grant checks run after thaw.
	drained, revalidate func(context.Context) error
}

// runLocked checks the original installation before and after each operation,
// including the ownership check and thaw. The intent must live outside the
// v1 attempt records and must not change the DATA directory itself. A lost
// lock requires operator recovery even when the freezer write was ambiguous.
func (w upgradeFreezeWindow) runLocked(ctx context.Context, data *os.File, installed Plan) error {
	if upgradeReviewExpired(ctx) || data == nil || data.Name() != installed.Config.Installer.DataDir || data.Name() != installed.Snapshot.DataDir {
		return ErrRecoveryRequired
	}
	stamp, err := lockedUpgradeDataStamp(data)
	if err != nil || stamp.Dev != installed.Snapshot.DataDevice || stamp.Ino != installed.Snapshot.DataInode {
		return ErrRecoveryRequired
	}
	intact := func() bool {
		current, err := lockedUpgradeDataStamp(data)
		return err == nil && current == stamp
	}
	return w.runChecked(ctx, intact)
}

func (w upgradeFreezeWindow) runChecked(ctx context.Context, intact func() bool) error {
	if upgradeReviewExpired(ctx) || intact == nil || w.check == nil || w.intent == nil || w.freeze == nil || w.inventory == nil ||
		w.owner == nil || w.thaw == nil || w.drained == nil || w.revalidate == nil {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for _, step := range []func(context.Context) error{w.check, w.intent, w.check} {
		if !intact() || upgradeReviewExpired(ctx) || step(ctx) != nil || !intact() || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
	}
	if w.inspect(ctx, intact) != nil || !intact() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	err := w.drained(ctx)
	if !intact() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	if err != nil {
		if errors.Is(err, ErrUpgradeCheckpointDependency) || errors.Is(err, ErrUpgradeRuntimeNotDrained) {
			return err
		}
		return ErrRecoveryRequired
	}
	if w.revalidate(ctx) != nil || !intact() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// Only the deferred owner and thaw calls use the independent cleanup
// deadline. Nested kernel waits inherit this marker, forward work never does.
type upgradeThawOnly struct{}
type upgradeThawLimit struct{}

func (w upgradeFreezeWindow) inspect(ctx context.Context, intact func() bool) (err error) {
	if !intact() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	// Even a failed write may have taken effect. Arm cleanup before issuing
	// the request and give it a separate deadline if the caller cancels.
	defer func() {
		// A late return from freeze may already have used part of the
		// reserved interval. Use the remaining time without renewing it.
		deadline := time.Now().Add(upgradeCleanupGrace)
		if limit, ok := ctx.Value(upgradeThawLimit{}).(time.Time); ok && limit.Before(deadline) {
			deadline = limit
		}
		cleanup, cancel := context.WithDeadline(context.WithValue(context.WithoutCancel(ctx), upgradeThawOnly{}, true), deadline)
		defer cancel()
		if !intact() || upgradeReviewExpired(cleanup) || w.owner(cleanup) != nil || !intact() || upgradeReviewExpired(cleanup) ||
			w.thaw(cleanup) != nil || !intact() || upgradeReviewExpired(cleanup) {
			err = ErrRecoveryRequired
		}
	}()
	if w.freeze(ctx) != nil || !intact() || upgradeReviewExpired(ctx) ||
		w.inventory(ctx) != nil || !intact() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}
