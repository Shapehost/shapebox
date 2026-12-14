package main

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestOutboxPruningDisabled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		prune := func(context.Context, time.Duration, int) (int64, error) {
			t.Error("unexpected prune")
			return 0, nil
		}
		defer startOutboxPruning(t.Context(), false, 0, prune, nil)()
		defer startOutboxPruning(t.Context(), true, time.Hour, prune, nil)()
		time.Sleep(time.Minute)
	})
}

func TestOutboxPruningSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, err := newControlPlaneMetrics()
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		calls := 0
		prune := func(ctx context.Context, window time.Duration, limit int) (int64, error) {
			if window != 2*time.Hour || limit != 1000 {
				t.Errorf("unexpected prune arguments %v, %d", window, limit)
			}
			if d, ok := ctx.Deadline(); !ok || time.Until(d) != 5*time.Second {
				t.Errorf("unexpected deadline %v", d)
			}
			if elapsed := time.Since(start); elapsed != time.Duration(calls)*30*time.Second {
				t.Errorf("call %d at %v", calls, elapsed)
			}
			calls++
			if calls == 2 || calls == 4 {
				// The second step times out. Shutdown cancels the fourth.
				<-ctx.Done()
				return 999, ctx.Err()
			}
			return 7, nil
		}
		stop := startOutboxPruning(t.Context(), false, 2*time.Hour, prune, m)
		time.Sleep(91 * time.Second)
		stop()
		time.Sleep(time.Minute)
		if calls != 4 {
			t.Fatalf("got %d calls", calls)
		}
		out := scrape(t, m)
		for _, expected := range []string{
			"shapebox_outbox_pruned_total 14",
			`shapebox_background_loop_failures_total{loop="outbox_prune"} 1`,
			`shapebox_background_loop_duration_seconds_count{loop="outbox_prune"} 4`,
		} {
			if !strings.Contains(out, expected+"\n") {
				t.Errorf("missing %q", expected)
			}
		}
	})
}

func TestOutboxPruningWithoutMetrics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		stop := startOutboxPruning(t.Context(), false, time.Hour, func(context.Context, time.Duration, int) (int64, error) {
			calls++
			return 1, nil
		}, nil)
		synctest.Wait()
		stop()
		if calls != 1 {
			t.Fatalf("got %d calls", calls)
		}
	})
}
