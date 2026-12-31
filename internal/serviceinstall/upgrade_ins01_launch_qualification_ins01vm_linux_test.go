//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01NodeBarrierWindow(t *testing.T) {
	for _, fault := range []string{"none", "early", "expired", "cancel", "loss", "thaw"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				first, released := context.WithTimeout(ctx, time.Second)
				defer released()
				end, _ := first.Deadline()
				w := &ins01ReleaseWindow{done: first.Done(), until: end}
				calls := 0
				wait := func(step context.Context) error {
					calls++
					if until, ok := step.Deadline(); !ok || !until.Equal(end) || step.Err() != nil {
						t.Fatal("window extended")
					}
					switch fault {
					case "cancel":
						cancel()
					case "loss":
						return ErrRecoveryRequired
					}
					return nil
				}
				for range 4 {
					if w.after(first, wait) != nil || calls != 0 || w.entered.Load() {
						t.Fatal("premature wait")
					}
				}
				other := ctx
				switch fault {
				case "expired":
					time.Sleep(time.Second)
				case "early":
				case "thaw":
					released()
					other = context.WithValue(ctx, upgradeThawOnly{}, true)
				default:
					released()
				}
				got := w.after(other, wait)
				ok := fault == "none"
				if (got == nil) != ok || w.confirmed.Load() != ok {
					t.Fatalf("unexpected result %v", got)
				}
				invoked := fault == "none" || fault == "loss" || fault == "cancel"
				if (calls == 1) != invoked || calls > 1 {
					t.Fatal("unexpected witness invocation", calls)
				}
				if ok || invoked {
					if (w.after(ctx, wait) == nil) != ok || calls != 1 || w.after(first, wait) == nil {
						t.Fatal("replayed window")
					}
				}
			})
		})
	}
}

func TestINS01NodeBarrierFirstFailure(t *testing.T) {
	for _, stage := range []string{"qualification-installer", "qualification-data", "qualification-held", "untrusted"} {
		t.Run(stage, func(t *testing.T) {
			gate := newINS01StartTurn()
			s := &ins01LaunchSession{timeline: &ins01LaunchTimeline{}, barrier: &ins01SupervisorBarrier{qualification: &ins01QualificationTurn{gate: gate}}}
			s.rejectQualification("qualification-dispatch")
			if gate.refusal.Load() != nil {
				t.Fatal("pre-release refusal misattributed")
			}
			gate.requested.Store(true)
			gate.reading.Store(true)
			s.rejectQualification(stage)
			gate.reject("qualification-witness")
			want := "launch-" + stage
			if stage == "untrusted" {
				want = "launch-installed"
			}
			if s.refusal() != want || gate.finish(t.Context()) {
				t.Fatal("first failure changed or failed gate released")
			}
		})
	}
}

func TestINS01NodeBarrierQualification(t *testing.T) {
	for _, fault := range []string{"none", "baseline", "silent", "release-twice", "witness", "owner", "window", "early", "lost-after", "deadline", "nil-reader"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				b := &ins01SupervisorBarrier{measured: make(chan struct{}), start: newINS01StartTurn()}
				b.start.finished.Store(true)
				b.used.Store(true)
				q := &ins01QualificationTurn{gate: newINS01StartTurn()}
				b.qualification = q
				lost := false
				check := func(step context.Context) error {
					if lost {
						return ErrRecoveryRequired
					}
					return step.Err()
				}
				e := machines.UpgradeHeartbeatEvidence{Forward: &upgradegrant.HeartbeatRegistration{}}
				q.observer = func(c context.Context, got machines.UpgradeHeartbeatEvidence, release func(context.Context) error) error {
					if got.Forward != e.Forward {
						return ErrRecoveryRequired
					}
					switch fault {
					case "baseline":
						return ErrRecoveryRequired
					case "silent":
						return nil
					case "owner":
						lost = true
					case "deadline":
						time.Sleep(time.Second)
					}
					if err := release(c); err != nil {
						return err
					}
					switch fault {
					case "witness":
						return ErrRecoveryRequired
					case "lost-after":
						lost = true
					case "release-twice":
						_ = release(c)
					}
					return nil
				}
				if fault == "nil-reader" {
					q.observer = nil
				}
				if fault == "early" {
					close(q.gate.arrived)
				}
				done := make(chan error, 1)
				go func() { done <- b.qualify(ctx, e, check) }()
				synctest.Wait()
				select {
				case <-b.measured:
					if fault == "baseline" || fault == "silent" || fault == "owner" || fault == "nil-reader" || fault == "deadline" {
						t.Fatal("early release")
					}
					if fault == "window" {
						cancel()
					} else if fault != "early" {
						if len(done) != 0 || !q.gate.requested.CompareAndSwap(false, true) || q.gate.finished.Load() {
							t.Fatal("did not await installer")
						}
						close(q.gate.arrived)
					}
				default:
				}
				err := <-done
				ok := fault == "none"
				if (err == nil) != ok || q.gate.finished.Load() != ok {
					t.Fatalf("wrong result %v", err)
				}
				select {
				case <-q.gate.measured:
					if !ok {
						t.Fatal("unwitnessed comparison allowed")
					}
				default:
					if ok {
						t.Fatal("missing comparison")
					}
				}
			})
		})
	}
}
