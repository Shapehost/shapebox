//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"testing"
	"time"
)

func TestINS01RollbackProgress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var p ins01RollbackProgress
	calls := 0
	step := func() error { calls++; return nil }
	ended, stop := context.WithCancel(ctx)
	stop()
	expired, end := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer end()
	for _, other := range []context.Context{nil, context.Background(), ended, expired} {
		if p.once(other, false, step) == nil {
			t.Fatal("unbounded or inactive wait")
		}
	}
	if p.once(ctx, false, nil) == nil || p.once(ctx, true, step) == nil || (*ins01RollbackProgress)(nil).once(ctx, false, step) == nil || calls != 0 {
		t.Fatal("released before the first heartbeat")
	}
	entered, finish, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- p.once(ctx, false, func() error { close(entered); <-finish; return nil })
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(finish)
		t.Fatal("first operation blocked")
	}
	if p.once(ctx, false, step) == nil || p.once(ctx, true, step) == nil || calls != 0 {
		close(finish)
		t.Fatal("accepted overlapping operations")
	}
	close(finish)
	if <-done != nil || p.once(ctx, false, step) == nil || p.once(ctx, true, step) != nil || calls != 1 || p.phase.Load() != 4 {
		t.Fatal("expected one heartbeat then one qualification")
	}
	if p.once(ctx, true, step) == nil || p.once(ctx, false, step) == nil || calls != 1 {
		t.Fatal("repeated completed turn")
	}
	for _, qualified := range []bool{false, true} {
		for _, cancelDuring := range []bool{false, true} {
			var one ins01RollbackProgress
			if qualified && one.once(ctx, false, step) != nil {
				t.Fatal("heartbeat refused")
			}
			short, abort := context.WithCancel(ctx)
			before := calls
			err := one.once(short, qualified, func() error {
				calls++
				if cancelDuring {
					abort()
					return nil
				}
				return ErrRecoveryRequired
			})
			abort()
			if err == nil || one.once(ctx, false, step) == nil || one.once(ctx, true, step) == nil || calls != before+1 {
				t.Fatal("failed operation did not consume its turn")
			}
		}
	}
	if (*ins01InstallerBarrier)(nil).canWaitForNode(ctx) || (&ins01InstallerBarrier{}).canWaitForNode(ctx) {
		t.Fatal("missing barrier")
	}
	var peer ins01RollbackPeer
	before := calls
	if peer.wait(ctx, false, step) == nil || calls != before {
		t.Fatal("missing peer")
	}
	var session ins01LaunchSession
	if _, err := session.answerRollbackProgress(ctx, ins01LaunchChallenge{Role: "unknown"}); err == nil || !session.failed.Load() {
		t.Fatal("invalid progress request")
	}
}
