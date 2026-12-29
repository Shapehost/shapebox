package serviceinstall

import (
	"context"
	"testing"
	"testing/synctest"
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
	if g.mode == "finishing" {
		// The peer has permission. Let the command complete before
		// the gate finishes processing the final acknowledgement.
		synctest.Wait()
		return ctx.Err()
	}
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

func TestUpgradeGatedDispatchApprovedCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &testHelperStartGate{mode: "finishing", running: make(chan struct{}), ready: make(chan struct{})}
		run := func(step context.Context) error {
			close(g.running)
			select {
			case <-g.ready:
				return nil
			case <-step.Done():
				return step.Err()
			}
		}
		check := func(ctx context.Context, pid int) error { return ctx.Err() }
		if err := dispatchGatedHelper(t.Context(), g, run, check, check); err != nil || g.aborted || !g.closed {
			t.Fatal("approved command interrupted its own admission", err)
		}
	})
}

// A skipped condition can make systemctl exit successfully without a
// helper. Its completion must interrupt both a waiting socket and either
// observation, without waiting for the outer start budget to expire.
func TestUpgradeGatedDispatchEarlySuccess(t *testing.T) {
	for _, phase := range []string{"waiting", "before", "after"} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			g := &testHelperStartGate{running: make(chan struct{}), ready: make(chan struct{})}
			waiting := make(chan struct{})
			if phase == "waiting" {
				g.mode = "job"
				close(waiting)
			}
			joined := false
			run := func(step context.Context) error {
				defer func() { joined = true }()
				close(g.running)
				select {
				case <-waiting:
					return nil
				case <-step.Done():
					return step.Err()
				}
			}
			var checks int
			check := func(at string) func(context.Context, int) error {
				return func(step context.Context, pid int) error {
					checks++
					if at == phase {
						close(waiting)
						<-step.Done()
						// A stale, positive observation must not open the gate.
						return nil
					}
					return step.Err()
				}
			}
			err := dispatchGatedHelper(ctx, g, run, check("before"), check("after"))
			want := map[string]int{"waiting": 0, "before": 1, "after": 2}[phase]
			if err != ErrRecoveryRequired || ctx.Err() != nil || checks != want || !g.aborted || g.closed || !joined {
				t.Fatal("late start admitted or command not joined", err, ctx.Err(), checks, g.aborted, g.closed, joined)
			}
			select {
			case <-g.ready:
				t.Fatal("gate signalled readiness after the job had finished")
			default:
			}
		})
	}
}
