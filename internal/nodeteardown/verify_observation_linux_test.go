package nodeteardown

import (
	"context"
	"os"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func TestVerifyObservationBoundary(t *testing.T) {
	for _, mode := range []string{"cancel", "archive", "unit"} {
		for _, retry := range []bool{false, true} {
			name := mode + "/verify"
			if retry {
				name = mode + "/retry"
			}
			t.Run(name, func(t *testing.T) {
				f := newApplyFixture(t, applyOptions{})
				result, err := f.apply()
				if err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(f.host(result.ReceiptPath))
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				units := f.env.Units
				calls := 0
				f.env.Units = func(c context.Context, unit string) (serviceinstall.ServiceState, error) {
					state, err := units(c, unit)
					calls++
					if calls == len(result.Receipt.Units) {
						switch mode {
						case "cancel":
							cancel()
						case "archive":
							a := result.Receipt.Archived[0]
							if err := os.Rename(f.host(a.To), f.host(a.From)); err != nil {
								t.Fatal(err)
							}
						case "unit":
							state.LoadState = "loaded"
						}
					}
					return state, err
				}
				if retry {
					got, err := Apply(ctx, f.env, f.applyInput())
					if err == nil || got.Status == StatusAlreadyApplied || got.Receipt != nil || got.ReceiptPath != "" {
						t.Errorf("retry disclosed success: status=%q err=%v", got.Status, err)
					}
				} else {
					report, err := Verify(ctx, f.env, raw)
					if err == nil || report.Status == StatusVerified || len(report.Problems) == 0 {
						t.Errorf("verified stale report: %+v err=%v", report, err)
					}
				}
				if calls != len(result.Receipt.Units) {
					t.Fatalf("missed unit boundary: %d calls", calls)
				}
			})
		}
	}
}
