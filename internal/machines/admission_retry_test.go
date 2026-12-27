package machines

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

func TestPlacementRetryDeadline(t *testing.T) {
	// Even the shortest first backoff exceeds this budget. A node becoming
	// available just after the deadline must not trigger a late admission.
	const budget = time.Millisecond
	for _, tc := range []struct {
		name         string
		budget, work time.Duration
		cancel       bool
		want         error
	}{
		{"expires during pause", budget, 0, false, ErrNoCapacity},
		{"expires during attempt", budget, budget, false, ErrNoCapacity},
		{"zero allows one attempt", 0, 0, false, ErrNoCapacity},
		{"cancellation wins on contention", budget, 2 * budget, true, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				start := time.Now()
				calls := 0
				m, replayed, err := retryContendedPlacement(ctx, tc.budget, func() (Machine, bool, error) {
					calls++
					if calls > 1 {
						return Machine{ID: "late"}, true, nil
					}
					time.Sleep(tc.work)
					if tc.cancel {
						cancel()
					}
					return Machine{}, false, errPlacementContended
				})
				if elapsed := time.Since(start); calls != 1 || err != tc.want || replayed || m.ID != "" || elapsed != max(tc.budget, tc.work) {
					t.Fatalf("calls=%d err=%v replayed=%t id=%q elapsed=%s", calls, err, replayed, m.ID, elapsed)
				}
			})
		})
	}
}

func TestPlacementRetryRespectsCanceledCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err := retryContendedPlacement(ctx, time.Second, func() (Machine, bool, error) {
		t.Fatal("started transaction for canceled caller")
		return Machine{}, false, nil
	})
	if err != context.Canceled {
		t.Fatal(err)
	}
}

func TestPlacementRetryPreservesCommittedResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		calls := 0
		m, replayed, err := retryContendedPlacement(ctx, time.Second, func() (Machine, bool, error) {
			calls++
			if calls == 1 {
				return Machine{}, false, errPlacementContended
			}
			// The transaction started within the retry window but the caller
			// canceled while the successful replay response was in flight.
			time.Sleep(2 * time.Second)
			cancel()
			return Machine{ID: "committed"}, true, nil
		})
		if calls != 2 || err != nil || !replayed || m.ID != "committed" {
			t.Fatalf("calls=%d err=%v replayed=%t id=%q", calls, err, replayed, m.ID)
		}
	})
}

func TestPlacementDriverCancellation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		failure     error
		expire      bool
		wantContext bool
	}{
		{"deadline", driver.ErrBadConn, true, true},
		{"wrapped", fmt.Errorf("query: %w", driver.ErrBadConn), true, true},
		{"live", driver.ErrBadConn, false, false},
		{"capacity", ErrNoCapacity, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				calls := 0
				_, _, err := retryContendedPlacement(ctx, 2*time.Second, func() (Machine, bool, error) {
					calls++
					if tc.expire {
						<-ctx.Done()
					}
					return Machine{}, false, tc.failure
				})
				if calls != 1 || !errors.Is(err, tc.failure) || errors.Is(err, context.DeadlineExceeded) != tc.wantContext {
					t.Fatalf("calls=%d err=%v", calls, err)
				}
			})
		})
	}
}
