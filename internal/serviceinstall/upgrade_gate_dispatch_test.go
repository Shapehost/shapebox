package serviceinstall

import (
	"context"
	"testing"
	"time"
)

type testHelperStartGate struct {
	mode            string
	running, ready  chan struct{}
	closed, aborted bool
}

func (g *testHelperStartGate) Admit(ctx context.Context, before, after func(context.Context, int) error) error {
	select {
	case <-g.running:
	case <-ctx.Done():
		return ctx.Err()
	}
	if g.mode == "job" {
		<-ctx.Done()
		return ctx.Err()
	}
	if before(ctx, 42) != nil || after(ctx, 42) != nil {
		return ErrRecoveryRequired
	}
	close(g.ready)
	return nil
}
func (g *testHelperStartGate) Abort() { g.aborted = true }
func (g *testHelperStartGate) Close() error {
	g.closed = true
	if g.mode == "close" {
		return ErrRecoveryRequired
	}
	return nil
}

func TestUpgradeGatedDispatch(t *testing.T) {
	for _, name := range []string{"success", "job", "before", "after", "late_job_failure", "close"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			g := &testHelperStartGate{mode: name, running: make(chan struct{}), ready: make(chan struct{})}
			joined := false
			run := func(step context.Context) error {
				defer func() { joined = true }()
				close(g.running)
				if name == "job" {
					return ErrRecoveryRequired
				}
				select {
				case <-step.Done():
					return step.Err()
				case <-g.ready:
				}
				if name == "late_job_failure" {
					return ErrRecoveryRequired
				}
				return nil
			}
			checks := 0
			check := func(step context.Context, pid int) error {
				checks++
				if pid != 42 || step.Err() != nil || checks == 1 && name == "before" || checks == 2 && name == "after" {
					return ErrRecoveryRequired
				}
				return nil
			}
			err := dispatchGatedHelper(ctx, g, run, check, check)
			want := 2
			if name == "job" {
				want = 0
			} else if name == "before" {
				want = 1
			}
			if (err == nil) != (name == "success") || !joined || checks != want || g.closed != (name == "success" || name == "close") || g.aborted == g.closed || ctx.Err() != nil {
				t.Fatal("unexpected gate cleanup or progress", err, joined, checks, g.closed, g.aborted)
			}
		})
	}
}
