//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Matching the stage supervisor's pre-stop source is mandatory. The
// independently captured source arrives before either side waits for
// admission_closed. No sleeps, service jobs or real host state here.
func TestINS01RollbackMeasurementSourceFence(t *testing.T) {
	expected := hash([]byte("owner-bound source"))
	for _, name := range []string{"same", "other", "revoked", "expired"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			var m ins01RollbackMeasurement
			entered := make(chan struct{})
			var once sync.Once
			live := func(context.Context) error {
				once.Do(func() { close(entered) })
				if name == "revoked" && m.source.Load() != nil {
					return ErrRecoveryRequired
				}
				return nil
			}
			done := make(chan error, 1)
			go func() { done <- m.waitSource(ctx, expected, live) }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("source wait did not start")
			}
			select {
			case <-done:
				t.Fatal("source wait released before measurement")
			default:
			}
			got := expected
			if name == "other" {
				got = hash([]byte("different process"))
			}
			if name == "expired" {
				cancel()
			} else {
				m.source.Store(&got)
			}
			if err := <-done; (err == nil) != (name == "same") {
				t.Fatal("wrong capture decision")
			}
		})
	}
}

func TestINS01RollbackMeasurementReceipt(t *testing.T) {
	for _, n := range []int{6, 8} {
		o, f := ins01RollbackWitnessFixture(t, n)
		now := f.now.Add(12 * time.Second)
		e, ok := o.rollbackEvidence(now, now.Add(20*time.Second))
		if !ok {
			t.Fatal("missing registration")
		}
		target, ok := upgradedPlan(f.e.Installed, f.e.Manifest)
		if !ok {
			t.Fatal("missing candidate")
		}
		_, r := fullRollbackRecords(t, f, n, target, []byte("original preflight"))
		r.VerifiedAt = now
		reg := e.Rollback.Registration
		times := slices.Clone(r.Evidence.StageTimes)
		matches := func(receipt upgradegrant.RollbackReceipt, registration upgradegrant.RollbackHeartbeatRegistration) bool {
			return ins01RollbackMatches(receipt, registration, times, f.initial.ManifestSHA256, f.b.ManifestSHA256, now)
		}
		if !r.Valid() || !reg.Valid() || matches(r, reg) != (n == 8) {
			t.Fatalf("wrong rollback path at %d", n)
		}
		if n != 8 {
			continue
		}
		for _, name := range []string{"source", "target", "binding", "prefix", "time", "expired", "future", "outcome", "generation", "source generation"} {
			t.Run(name, func(t *testing.T) {
				a, b := r, reg
				a.Evidence.StageTimes = slices.Clone(times)
				switch name {
				case "source":
					a.Evidence.FromManifestSHA256 = hash(nil)
				case "target":
					a.Evidence.ToManifestSHA256 = hash(nil)
				case "binding":
					b.Binding.PlanSHA256 = hash(nil)
				case "prefix":
					b.RollbackIntentSHA256 = hash(nil)
				case "time":
					a.Evidence.StageTimes[7] = a.Evidence.StageTimes[7].Add(time.Millisecond)
				case "expired":
					b.Expires = now.Truncate(time.Second)
				case "future":
					a.VerifiedAt = now.Add(time.Nanosecond)
				case "outcome":
					a.Outcome = "completed"
				case "generation":
					b.Generation = hash(nil)
				case "source generation":
					b.SourceGeneration = hash(nil)
				}
				if matches(a, b) {
					t.Fatal("accepted different observation")
				}
			})
		}
	}
}

func TestINS01RollbackMeasurementUnowned(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, name := range []string{"source", "protect", "ready", "challenge", "submit"} {
		t.Run(name, func(t *testing.T) {
			s := &ins01LaunchSession{timeline: &ins01LaunchTimeline{draft: &ins01LaunchDraft{}}, barrier: &ins01SupervisorBarrier{arrived: make(chan struct{}), measured: make(chan struct{})}}
			var err error
			switch name {
			case "source":
				err = s.rollbackCaptured(ctx, restoredFleetSource{})
			case "protect":
				err = s.rollbackProtect(ctx, false)
			case "ready":
				err = s.rollbackReady(ctx)
			case "challenge":
				_, err = s.rollbackAnswer(ctx, ins01LaunchChallenge{Role: ins01ConfirmRollbackMeasurement})
			case "submit":
				err = s.observeRollback(ctx, INS01ObservationInput{}, machines.UpgradeIssuerHead{}, func(context.Context, machines.UpgradeHeartbeatEvidence) error {
					t.Fatal("submitted unowned evidence")
					return nil
				})
			}
			m := &s.barrier.rollback
			if err == nil || !s.failed.Load() || m.source.Load() != nil || m.ready.Load() || m.matched.Load() || m.readback.Load() != nil {
				t.Fatal("unowned callback did not fail closed")
			}
		})
	}
}
