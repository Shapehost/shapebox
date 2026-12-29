package serviceinstall

import (
	"context"
	"sync/atomic"
)

type helperStartGate interface {
	Admit(context.Context, func(context.Context, int) error, func(context.Context, int) error) error
	Abort()
	Close() error
}

// The helper waits before announcing readiness. Only the systemctl call
// runs concurrently. All authority checks and lease changes stay on the
// installer goroutine, and every exit joins the bounded command.
func dispatchGatedHelper(ctx context.Context, gate helperStartGate, run func(context.Context) error, before, after func(context.Context, int) error) error {
	step, cancel := commandContext(ctx, "/usr/bin/systemctl", "start", helperUnitName)
	defer cancel()
	// A refused ExecCondition can end a start with exit status zero.
	// This notify helper cannot be ready until we have approved its
	// second observation. Never leave the gate waiting for another start
	// after observing an earlier completion. Publish approval before
	// returning to Admit, which may then send permission to the helper.
	var approved atomic.Bool
	approve := func(c context.Context, pid int) error {
		if after == nil || upgradeReviewExpired(step) || after(c, pid) != nil || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		approved.Store(true)
		return nil
	}
	done := make(chan error, 1)
	go func() {
		err := run(step)
		if !approved.Load() {
			err = ErrRecoveryRequired
		}
		if err != nil {
			cancel()
		}
		done <- err
	}()
	admission := gate.Admit(step, before, approve)
	if admission != nil {
		cancel()
	}
	job := <-done
	if admission != nil || job != nil || upgradeReviewExpired(step) {
		gate.Abort()
		return ErrRecoveryRequired
	}
	if gate.Close() != nil || upgradeReviewExpired(step) {
		return ErrRecoveryRequired
	}
	return nil
}
