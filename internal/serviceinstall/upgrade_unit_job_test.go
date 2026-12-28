package serviceinstall

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestUpgradeUnitJobRefusesReplacementWithoutRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conflict := errors.New("conflicting job")
		for _, tc := range []struct {
			action, unit string
			parent, want time.Duration
		}{
			{"start", helperUnitName, 3 * time.Minute, 125 * time.Second},
			{"start", nodeUnitName, 3 * time.Minute, 20 * time.Second},
			{"start", helperUnitName, 5 * time.Second, 5 * time.Second},
			{"stop", nodeUnitName, 30 * time.Second, 30 * time.Second},
			{"stop", helperUnitName, 40 * time.Second, 40 * time.Second},
		} {
			ctx, cancel := context.WithTimeout(t.Context(), tc.parent)
			calls := 0
			err := dispatchUpgradeUnitJob(ctx, tc.action, tc.unit, func(step context.Context, binary string, args ...string) ([]byte, error) {
				calls++
				if binary != "/usr/bin/systemctl" || !slices.Equal(args, []string{"--job-mode=fail", tc.action, tc.unit}) {
					t.Fatalf("unexpected command %q %q", binary, args)
				}
				if deadline, ok := step.Deadline(); !ok || time.Until(deadline) != tc.want {
					t.Fatalf("%q budget = %s, want %s", args, time.Until(deadline), tc.want)
				}
				return nil, conflict
			})
			cancel()
			if calls != 1 || err != conflict {
				t.Fatalf("%s %s dispatched %d times, error %v", tc.action, tc.unit, calls, err)
			}
		}
	})
}

func TestUpgradeUnitJobRejectsInvalidDispatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	stopped, stop := context.WithCancel(ctx)
	stop()
	run := func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("invalid job dispatched")
		return nil, nil
	}
	for _, tc := range []struct {
		ctx          context.Context
		action, unit string
	}{
		{ctx, "restart", nodeUnitName},
		{ctx, "start", networkUnitName},
		{ctx, "stop", "other.service"},
		{stopped, "start", helperUnitName},
		{context.Background(), "stop", helperUnitName},
	} {
		if dispatchUpgradeUnitJob(tc.ctx, tc.action, tc.unit, run) == nil {
			t.Fatalf("accepted %s %s", tc.action, tc.unit)
		}
	}
	if dispatchUpgradeUnitJob(ctx, "start", nodeUnitName, nil) == nil {
		t.Fatal("accepted missing runner")
	}
}
