package serviceinstall

import (
	"context"
	"testing"
	"time"
)

func TestUpgradeStageClock(t *testing.T) {
	for _, name := range []string{"fresh", "confirmed", "changed", "stale", "future", "zero", "zone", "error", "lost", "canceled", "missing"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			floor := time.Now().UTC().Add(-time.Minute)
			stage := "staged"
			if name == "confirmed" || name == "changed" {
				stage = "intent"
			}
			calls, checks := 0, 0
			stable := func(context.Context) error {
				checks++
				if name == "lost" && checks == 2 {
					return ErrRecoveryRequired
				}
				return nil
			}
			var sampled time.Time
			in := upgradeCompletionInput{stageClock: func(_ context.Context, s string) (time.Time, error) {
				if checks != 1 || s != stage {
					t.Fatal("unprotected request")
				}
				calls++
				sampled = time.Now().UTC()
				switch name {
				case "confirmed", "stale":
					sampled = floor
				case "changed":
					sampled = floor.Add(time.Second)
				case "future":
					sampled = sampled.Add(time.Hour)
				case "zero":
					sampled = time.Time{}
				case "zone":
					sampled = sampled.In(time.FixedZone("other", 0))
				case "error":
					return sampled, ErrRecoveryRequired
				case "canceled":
					cancel()
				}
				return sampled, nil
			}}
			if name == "missing" {
				in.stageClock = nil
			}
			got, err := in.stageTime(ctx, stage, floor, stable)
			if name == "fresh" || name == "confirmed" {
				if err != nil || got != sampled || calls != 1 || checks != 2 {
					t.Fatal("lost supervised instant", got, err)
				}
			} else if err != ErrRecoveryRequired || !got.IsZero() || name != "missing" && calls != 1 {
				t.Fatal("uncertain stage time", got, err)
			}
		})
	}
}
