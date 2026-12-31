package serviceinstall

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPairedUpgradeReads(t *testing.T) {
	// Neither side can complete until both independent reads have begun.
	for _, fault := range []string{"none", "first", "second", "expired"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			a, b := make(chan struct{}), make(chan struct{})
			var ended [2]bool
			read := func(i int, tag string, start, peer chan struct{}) func(context.Context) (int, error) {
				return func(step context.Context) (int, error) {
					defer func() { ended[i] = true }()
					close(start)
					select {
					case <-peer:
					case <-ctx.Done():
						return 0, ctx.Err()
					}
					switch fault {
					case "none":
						return i + 1, nil
					case tag:
						return i + 1, errors.New("unconfirmed")
					case "expired":
						cancel()
					}
					// Even a successful reply must be discarded on cancellation.
					<-step.Done()
					return i + 1, nil
				}
			}
			one, two, err := pairedUpgradeReads(ctx, read(0, "first", a, b), read(1, "second", b, a))
			got := [2]int{one, two}
			if ended != [2]bool{true, true} || ctx.Err() == context.DeadlineExceeded {
				t.Fatalf("readers not joined or failed to signal cancellation %v %v", ended, ctx.Err())
			}
			if fault == "none" {
				if err != nil || got != [2]int{1, 2} {
					t.Fatalf("lost order %v %v", got, err)
				}
			} else if err != ErrRecoveryRequired || got != [2]int{} {
				t.Fatalf("partial pair %v %v", got, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	unexpected := func(context.Context) (int, error) { t.Error("unexpected read"); return 0, nil }
	if _, _, err := pairedUpgradeReads(ctx, unexpected, unexpected); err != ErrRecoveryRequired {
		t.Fatal("canceled pair accepted")
	}
	if _, _, err := pairedUpgradeReads[int, string](t.Context(), unexpected, nil); err != ErrRecoveryRequired {
		t.Fatal("missing peer accepted")
	}
}
