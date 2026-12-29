package serviceinstall

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

type testFleetPin struct {
	held bool
	step func(string) error
}

func (p *testFleetPin) Intact() bool { return p.step("intact") == nil }

func (p *testFleetPin) ClaimFleet() error {
	if p.held || p.step("claim") != nil {
		return ErrRecoveryRequired
	}
	p.held = true
	return nil
}

func (p *testFleetPin) Release() error {
	if !p.held || p.step("release") != nil {
		return ErrRecoveryRequired
	}
	p.held = false
	return nil
}

func TestUpgradeFleetWindow(t *testing.T) {
	// Even when a helper command fails, the journal writer needs to
	// distinguish an attempted dispatch from a failure of its authority.
	check := []string{"intact", "authority", "intact"}
	cycle := slices.Concat(check, []string{"stop", "claim"}, check, check, check, []string{"release"}, check, []string{"start"}, check)
	for _, tc := range []struct {
		name string
		fail int
	}{
		{"forward_and_rollback", 0},
		{"expired", 0},
		{"pin_before", 1},
		{"authority", 2},
		{"pin_after", 3},
		{"stop", 4},
		{"cancel_after_stop", 4},
		{"claim", 5},
		{"authority_after_claim", 7},
		{"pin_before_release", 11},
		{"release", 15},
		{"cancel_after_release", 15},
		{"authority_after_release", 17},
		{"start", 19},
		{"authority_after_start", 21},
		{"pin_after_start", 22},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			if tc.name == "expired" {
				expired, done := context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer done()
				ctx = expired
			}
			var events []string
			injected := false
			step := func(name string) error {
				events = append(events, name)
				if !injected && len(events) == tc.fail {
					injected = true
					if tc.name == "cancel_after_stop" || tc.name == "cancel_after_release" {
						cancel()
						return nil
					}
					return errors.New("injected fleet transition failure")
				}
				return nil
			}
			pin := &testFleetPin{step: step}
			window := upgradeFleetWindow{pin: pin, authority: func(context.Context) error { return step("authority") }}
			stop := func(context.Context) error {
				if pin.held {
					t.Fatal("installer held the running helper's lease")
				}
				return step("stop")
			}
			start := func(stepCtx context.Context, release func(context.Context) error) error {
				if !pin.held {
					t.Fatal("dispatch without lease")
				}
				if err := release(stepCtx); err != nil {
					return err
				}
				if pin.held {
					t.Fatal("start before lease release")
				}
				return step("start")
			}
			run := func() error {
				if err := window.stop(ctx, stop); err != nil {
					return err
				}
				if !pin.held {
					t.Fatal("missing lease after stop")
				}
				return window.start(ctx, func(context.Context) bool { return true }, start)
			}
			err := run()
			if tc.name == "forward_and_rollback" {
				if err != nil || pin.held {
					t.Fatal("incorrect forward handoff", events, err)
				}
				if err := run(); err != nil || pin.held || !slices.Equal(events, slices.Concat(cycle, cycle)) {
					t.Fatal("incorrect forward or rollback handoff", events, err)
				}
				return
			}
			end := tc.fail
			if tc.name == "start" {
				// Recheck authority even after a dispatched start returns an error.
				end = len(cycle)
			}
			if !errors.Is(err, ErrRecoveryRequired) || !slices.Equal(events, cycle[:end]) {
				t.Fatal("unexpected progress after failure", events, err)
			}
			// A fresh context cannot reset an expired or uncertain attempt.
			fresh, done := context.WithTimeout(t.Context(), time.Minute)
			defer done()
			events = nil
			if tc.name == "stop" || tc.name == "start" {
				if window.check(fresh) != nil || !slices.Equal(events, check) {
					t.Fatal("command failure prevented journal authority check", events)
				}
			} else if window.check(fresh) == nil {
				t.Fatal("lost authority restored")
			}
			events = nil
			if window.stop(fresh, stop) == nil || window.start(fresh, func(context.Context) bool { return true }, start) == nil || slices.Contains(events, "stop") || slices.Contains(events, "start") || slices.Contains(events, "claim") || slices.Contains(events, "release") {
				t.Fatal("dispatched again after failure", events)
			}
		})
	}
}

func TestUpgradeFleetSupervision(t *testing.T) {
	for _, name := range []string{"missing", "before_dispatch", "before_unlock", "after_unlock", "after_dispatch"} {
		t.Run(name, func(t *testing.T) {
			live := true
			guard := func(context.Context) bool { return live }
			if name == "missing" {
				guard = nil
			}
			checks, dispatches, releases := 0, 0, 0
			pin := &testFleetPin{held: true, step: func(op string) error {
				if op == "release" {
					releases++
				}
				return nil
			}}
			window := upgradeFleetWindow{pin: pin, held: true, authority: func(context.Context) error {
				checks++
				if checks == 1 && name == "before_dispatch" || checks == 2 && name == "before_unlock" ||
					checks == 3 && name == "after_unlock" || checks == 4 && name == "after_dispatch" {
					live = false
				}
				return nil
			}}
			dispatch := func(ctx context.Context, release func(context.Context) error) error {
				dispatches++
				return release(ctx)
			}
			err := window.start(t.Context(), guard, dispatch)
			wantDispatches, wantReleases := 1, 0
			if name == "missing" || name == "before_dispatch" {
				wantDispatches = 0
			}
			if name == "after_unlock" || name == "after_dispatch" {
				wantReleases = 1
			}
			live = true
			if err != ErrRecoveryRequired || !window.lost || !window.failed || window.start(t.Context(), guard, dispatch) == nil ||
				dispatches != wantDispatches || releases != wantReleases || pin.held != (wantReleases == 0) {
				t.Fatal("lost supervision allowed a dispatch or lease transfer", err, dispatches, releases)
			}
		})
	}
}

func TestUpgradeFleetReleaseOnce(t *testing.T) {
	for _, name := range []string{"missing", "repeated", "expired", "late"} {
		t.Run(name, func(t *testing.T) {
			pin := &testFleetPin{held: true, step: func(string) error { return nil }}
			w := upgradeFleetWindow{pin: pin, held: true, authority: func(context.Context) error { return nil }}
			var later func(context.Context) error
			err := w.start(t.Context(), func(context.Context) bool { return true }, func(ctx context.Context, release func(context.Context) error) error {
				later = release
				switch name {
				case "repeated":
					if release(ctx) != nil {
						t.Fatal("initial release failed")
					}
					_ = release(ctx)
				case "expired":
					expired, cancel := context.WithCancel(ctx)
					cancel()
					_ = release(expired)
				}
				return nil
			})
			if err == nil || w.check(t.Context()) == nil || later == nil || later(t.Context()) == nil || pin.held != (name != "repeated") {
				t.Fatal("uncertain handoff did not fail closed")
			}
		})
	}
}
