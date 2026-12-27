package nodeteardown

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func TestMixedApplySelection(t *testing.T) {
	f := newApplyFixture(t, applyOptions{workspace: true})
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	f.env.Lock = func(data string) (io.Closer, error) {
		f.locks++
		return serviceinstall.LockInstallData(f.host(data))
	}
	before := outsideSnapshot(t, f.root, nil)
	for _, tc := range []struct {
		name     string
		ordinary *ordinaryApplyReview
		paired   *pairedApplyReview
		locks    int
	}{
		{"both assignments", &ordinaryApplyReview{}, nil, 0},
		{"both journals", nil, &pairedApplyReview{}, 0},
		{"all", &ordinaryApplyReview{}, &pairedApplyReview{}, 0},
		{"ordinary plan", nil, nil, 1},
		{"check only", nil, nil, 0},
		{"caller inventory", nil, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, in := f.env, f.applyInput()
			in.Check = tc.name == "check only"
			if tc.name == "caller inventory" {
				env.InventoryRequest = &hostruntime.RecoveryInventoryRequest{}
			}
			locks := f.locks
			err := compareSelectedInventoryBeforeApply(ctx, env, in, tc.ordinary, tc.paired, &mixedApplyReview{})
			if err != errInventoryPreview || f.locks != locks+tc.locks || len(f.calls) != 0 || f.rollbacks != 0 || outsideSnapshot(t, f.root, nil) != before {
				t.Fatal("mixed selection reached the wrong stage or changed state", err, f.locks-locks)
			}
		})
	}
}

func TestInventoryApplyWindow(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	expiry := start.Add(3 * time.Minute)
	for _, name := range []string{"ordinary", "mixed", "paired"} {
		t.Run(name, func(t *testing.T) {
			var ordinary *ordinaryApplyReview
			var mixed *mixedApplyReview
			var paired *pairedApplyReview
			var assignment inventoryRevalidation
			var journal pairedInventoryRevalidation
			switch name {
			case "ordinary":
				ordinary = &ordinaryApplyReview{}
				ordinary.review.review.revalidation = &assignment
			case "mixed":
				mixed = &mixedApplyReview{}
				mixed.review.review.revalidation = &assignment
			case "paired":
				paired = &pairedApplyReview{}
				paired.review.pairedRefresh = &journal
			}
			selectWindow := func() inventoryApplyWindow { return selectedApplyWindow(ordinary, paired, mixed) }
			if selectWindow() != (inventoryApplyWindow{}) {
				t.Fatal("unexpected initial bounds")
			}
			assignment.expected.IssuedAt, assignment.expected.ExpiresAt = start.Unix(), expiry.Unix()
			journal.expected.IssuedAt, journal.expected.ExpiresAt = start.Unix(), expiry.Unix()
			window := selectWindow()
			// Widen the caller's copy after selection. The final callback
			// must still be bounded by the original signed seconds.
			assignment.expected.IssuedAt--
			assignment.expected.ExpiresAt++
			journal.expected.IssuedAt--
			journal.expected.ExpiresAt++
			if window == selectWindow() {
				t.Fatal("missed changed authority")
			}
			for _, tc := range []struct {
				name            string
				deadline, after time.Time
				called, want    bool
			}{
				{"issued", expiry, start, true, true},
				{"last instant", expiry, expiry.Add(-time.Nanosecond), true, true},
				{"rollback", expiry, start.Add(-time.Nanosecond), true, false},
				{"expired", expiry, expiry, true, false},
				{"caller deadline", start.Add(time.Minute), start.Add(time.Minute), true, false},
				{"extended deadline", expiry.Add(time.Nanosecond), start, false, false},
				{"canceled", expiry, start, true, false},
				{"journal changed", expiry, start, true, false},
			} {
				ctx, cancel := context.WithDeadline(t.Context(), tc.deadline)
				now, calls := start, 0
				fresh := func() bool {
					calls++
					now = tc.after
					if tc.name == "canceled" {
						cancel()
					}
					return tc.name != "journal changed"
				}
				got := window.confirm(ctx, fresh, func() time.Time { return now })
				cancel()
				if got != tc.want || calls > 1 || (calls == 1) != tc.called {
					t.Errorf("%s: got %t with %d final observations", tc.name, got, calls)
				}
			}
		})
	}
}
