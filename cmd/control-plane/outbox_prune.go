package main

import (
	"context"
	"fmt"
	"os"
	"time"
)

// Use a separate ticker so slow privacy maintenance cannot delay retention.
// Like the other write loops, this never runs during historical recovery.
func startOutboxPruning(ctx context.Context, historical bool, window time.Duration,
	prune func(context.Context, time.Duration, int) (int64, error), m *controlPlaneMetrics) func() {
	if window <= 0 {
		return func() {}
	}
	return startControlPlaneMaintenance(ctx, historical, func(ctx context.Context) {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for ctx.Err() == nil {
			start := time.Now()
			batch, cancel := context.WithTimeout(ctx, 5*time.Second)
			rows, err := prune(batch, window, 1000)
			cancel()
			failed := err != nil && ctx.Err() == nil
			m.observeLoop("outbox_prune", start, failed)
			if failed {
				fmt.Fprintln(os.Stderr, "Outbox runtime event cleanup deferred")
			}
			if err == nil && m != nil {
				m.outboxPruned.Add(float64(rows))
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}
