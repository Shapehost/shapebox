//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage

package serviceinstall

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestINS01StageLoss(t *testing.T) {
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	for _, tc := range []struct {
		ctx             context.Context
		loss, why, want string
	}{
		{expired, "", "writer-recovery", "cycle-deadline writer-recovery"},
		{expired, "", "stage-readback", "cycle-deadline stage-readback"},
		{expired, "issue-node-exit", "writer-recovery", "cycle-loss issue-node-exit"},
		{expired, "", "arbitrary text", "cycle-deadline"},
		{t.Context(), "", "", "cycle-loss"},
		{t.Context(), "unknown", "writer-recovery", "cycle-loss"},
		{t.Context(), "", "echo-changed", "cycle-loss echo-changed"},
		{t.Context(), "", "writer-recovery\nnot-trusted", "cycle-loss"},
	} {
		if got := ins01StageLoss(tc.ctx, tc.loss, tc.why); got != tc.want {
			t.Errorf("loss = %q, want %q", got, tc.want)
		}
	}
}

func TestINS01StagePairedUnits(t *testing.T) {
	const boot = "12345678-1234-1234-1234-123456789abc"
	const properties = "Result=success\nNRestarts=0\nInvocationID=0123456789abcdef0123456789abcdef\nExecMainStartTimestampMonotonic=90\n"
	raw := func(unit string, pid int, policy string) []byte {
		return fmt.Appendf(nil, "Id=%s\nLoadState=loaded\nActiveState=active\nSubState=running\nFragmentPath=%s\nDropInPaths=\nMainPID=%d\n%s%sUnitFileState=disabled\nControlPID=0\nJob=\nTriggeredBy=\nControlGroup=/system.slice/%s\nStateChangeTimestampMonotonic=100\n", unit, unitPath(unit), pid, properties, policy, unit)
	}
	for _, name := range []string{"before", "after", "malformed-helper", "restarted-node"} {
		t.Run(name, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			pid := 123
			if name == "after" {
				pid++
			}
			var calls atomic.Int32
			both := make(chan struct{})
			show := ins01PairShow(true, Plan{}, func(step context.Context, unit string) ([]byte, error) {
				if calls.Add(1) == 2 {
					close(both)
				}
				select {
				case <-both:
				case <-step.Done():
					return nil, step.Err()
				}
				switch unit {
				case nodeUnitName:
					out := raw(unit, pid, nodePolicyFixture)
					if name == "restarted-node" {
						out = []byte(strings.Replace(string(out), "NRestarts=0", "NRestarts=1", 1))
					}
					return out, nil
				case helperUnitName:
					if name == "malformed-helper" {
						return raw(unit, 234, nodePolicyFixture), nil
					}
					return raw(unit, 234, helperPolicyFixture), nil
				}
				return nil, ErrRecoveryRequired
			})
			got, err := readRunningUpgradeUnits(ctx, Plan{}, boot, show)
			if calls.Load() != 2 || ctx.Err() != nil {
				t.Fatal("unit reads did not overlap exactly once")
			}
			if name == "before" || name == "after" {
				if err != nil || got.node.MainPID != pid || got.helper.MainPID != 234 {
					t.Fatal("lost fresh unit observations")
				}
				if _, err := show(ctx, helperUnitName); err != ErrRecoveryRequired || calls.Load() != 2 {
					t.Fatal("replayed paired response")
				}
			} else if err != ErrRecoveryRequired || got != (runningUpgradeUnits{}) {
				t.Fatal("accepted invalid active unit")
			}
		})
	}
}

func TestINS01StagePairedReload(t *testing.T) {
	const ok = "NeedDaemonReload=no\n"
	for _, bad := range []string{nodeUnitName, helperUnitName} {
		for _, mode := range []string{"command", "stale", "duplicate", "canceled", "current"} {
			t.Run(bad+"/"+mode, func(t *testing.T) {
				ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
				defer stop()
				waiting, joined := make(chan struct{}), make(chan struct{})
				show := ins01PairShow(true, Plan{}, func(step context.Context, unit string) ([]byte, error) {
					if unit != bad {
						close(waiting)
						if mode == "command" || mode == "canceled" {
							<-step.Done()
						}
						close(joined)
						return []byte(ok), nil
					}
					select {
					case <-waiting:
					case <-step.Done():
						return nil, step.Err()
					}
					switch mode {
					case "command":
						return []byte(ok), context.Canceled
					case "stale":
						return []byte("NeedDaemonReload=yes\n"), nil
					case "duplicate":
						return []byte(ok + ok), nil
					case "canceled":
						stop()
					}
					return []byte(ok), nil
				})
				err := requireCurrentUnits(ctx, Plan{}, show)
				if mode == "current" && err != nil || mode != "current" && err != ErrRecoveryRequired || ctx.Err() == context.DeadlineExceeded {
					t.Fatal("wrong reload result or unbounded sibling")
				}
				select {
				case <-joined:
				default:
					t.Fatal("returned before sibling exited")
				}
			})
		}
	}
}

func TestINS01StageSerialGuards(t *testing.T) {
	for _, p := range []Plan{{}, {Forwarding: &ForwardingPlan{}}} {
		var calls atomic.Int32
		show := ins01PairShow(p.Forwarding != nil, p, func(_ context.Context, unit string) ([]byte, error) {
			calls.Add(1)
			return []byte(unit), nil
		})
		first := installationUnits(p)[0]
		got, err := show(t.Context(), first)
		if err != nil || string(got) != first || calls.Load() != 1 {
			t.Fatal("changed the ordinary serial path")
		}
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	var calls atomic.Int32
	show := ins01PairShow(true, Plan{}, func(context.Context, string) ([]byte, error) {
		calls.Add(1)
		return nil, ErrRecoveryRequired
	})
	if _, err := readRunningUpgradeUnits(t.Context(), Plan{}, "invalid", show); err != ErrRecoveryRequired ||
		requireCurrentUnits(ctx, Plan{}, show) != ErrRecoveryRequired || calls.Load() != 0 {
		t.Fatal("issued a unit read before validation")
	}
}
