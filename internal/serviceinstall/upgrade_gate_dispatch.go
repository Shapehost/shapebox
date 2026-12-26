package serviceinstall

import "context"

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
	done := make(chan error, 1)
	go func() {
		err := run(step)
		if err != nil {
			cancel()
		}
		done <- err
	}()
	admission := gate.Admit(step, before, after)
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
