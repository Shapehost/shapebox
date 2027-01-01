//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"testing"
	"time"
)

func TestINS01SessionDenyIncomplete(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var absent *ins01LaunchSession
	if absent.retire() != ErrRecoveryRequired || absent.guard(ctx, false) != ErrRecoveryRequired || absent.serve(ctx, nil, ins01LaunchRequest{}) != ErrRecoveryRequired {
		t.Fatal("unbound session admitted")
	}
	s := &ins01LaunchSession{first: make(chan struct{})}
	if s.serve(ctx, nil, ins01LaunchRequest{}) != ErrRecoveryRequired || !s.failed.Load() || !s.started.Load() ||
		s.serve(ctx, nil, ins01LaunchRequest{}) != ErrRecoveryRequired || s.ended.Load() {
		t.Fatal("incomplete listener admitted")
	}
	for _, deny := range []string{"before-auth", "missing-locks", "missing-source", "late", "closed", "cancelled"} {
		t.Run(deny, func(t *testing.T) {
			step, stop := context.WithCancel(ctx)
			defer stop()
			gate := &ins01LaunchSession{first: make(chan struct{})}
			gate.started.Store(deny != "late")
			gate.ended.Store(deny == "closed")
			if deny != "before-auth" {
				gate.holder.Store(&ins01StageHolders{})
			}
			if deny == "cancelled" {
				stop()
			}
			if gate.guard(step, deny == "missing-source") != ErrRecoveryRequired || !gate.failed.Load() ||
				gate.guard(ctx, false) != ErrRecoveryRequired || gate.announced.Load() {
				t.Fatal("premature stage announced")
			}
			select {
			case <-gate.first:
				t.Fatal("unexpected notification")
			default:
			}
		})
	}
}
