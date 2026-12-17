package previeworigin

import (
	"context"
	"testing"
	"time"
)

func testCustomerDeadline(t *testing.T, now time.Time, project string, open func() (*customerConnection, string)) {
	t.Helper()
	for _, mode := range []string{"success", "parent_cancel", "parent_deadline"} {
		c, host := open()
		t.Run("traffic_"+mode, func(t *testing.T) {
			route := customerRoute{project, project, "app", host, 11, now.Add(time.Hour)}
			budget := 5 * time.Second
			if mode == "parent_deadline" {
				budget = 250 * time.Millisecond
			}
			parent, stop := context.WithTimeout(t.Context(), budget)
			defer stop()
			current := c.listener.current
			defer func() { c.listener.current = current }()
			var attachment, proof time.Time
			authorized := func(ctx context.Context) bool {
				attachment, _ = ctx.Deadline()
				return ctx.Err() == nil
			}
			c.listener.current = func(ctx context.Context, p, origin string, generation int64) bool {
				proof, _ = ctx.Deadline()
				if !current(ctx, p, origin, generation) {
					t.Fatal("expected current binding before cancellation")
				}
				if mode == "success" {
					return true
				}
				if mode == "parent_cancel" {
					// Cancel after the proof lookup begins, before the traffic timer.
					stop()
				}
				select {
				case <-ctx.Done():
					// At the parent deadline the independent stop timer
					// can win the race with the context timeout.
					if ctx.Err() != context.Canceled && !(mode == "parent_deadline" && ctx.Err() == context.DeadlineExceeded) {
						t.Fatalf("unexpected proof cancellation: %v", ctx.Err())
					}
				case <-time.After(2 * time.Second):
					t.Fatal("proof lookup outlived its parent")
				}
				// A stale positive result must never authorize the batch.
				return true
			}
			start := time.Now()
			deadline, valid := c.checkTraffic(parent, stop, route, authorized)
			if valid != (mode == "success") {
				t.Fatalf("unexpected traffic decision: %v", valid)
			}
			if mode == "success" && parent.Err() != nil {
				t.Fatal("successful check cancelled the attachment")
			}
			if mode == "parent_deadline" {
				if limit, _ := parent.Deadline(); !deadline.Equal(limit) {
					t.Fatalf("traffic deadline %v, want parent deadline %v", deadline, limit)
				}
			} else if deadline.Before(start.Add(500*time.Millisecond)) || deadline.After(time.Now().Add(500*time.Millisecond)) {
				t.Fatal("unexpected traffic budget")
			}
			if !attachment.Equal(deadline) || !proof.Equal(deadline) {
				t.Fatalf("attachment deadline %v, proof deadline %v, want %v", attachment, proof, deadline)
			}
		})
	}
}
