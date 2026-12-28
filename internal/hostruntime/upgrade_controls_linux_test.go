package hostruntime

import (
	"context"
	"testing"
)

func TestObserveUpgradeControlsRefusals(t *testing.T) {
	for _, name := range []string{"nil_context", "canceled", "policy", "fleet", "qualification", "digest", "pid"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r := envelopeFixture()
			pid := 2000000042
			want := ErrInvalid
			switch name {
			case "nil_context":
				ctx = nil
			case "canceled":
				cancel()
				want = context.Canceled
			case "policy":
				r.Policy.Node.TransferSlots = 0
			case "fleet":
				r.Fleet.MemoryMiB = 0
			case "qualification":
				r.QualificationReserve.MemoryMiB = 0
			case "pid":
				pid = 0
			case "digest":
				r.NodeExecutableSHA256 = "bad"
			}
			got, err := ObserveUpgradeControls(ctx, r.Policy, r.Fleet, r.QualificationReserve, r.NodeExecutableSHA256, pid)
			if got != nil || err != want {
				t.Fatal("unexpected observation or refusal", got, err)
			}
		})
	}
}
