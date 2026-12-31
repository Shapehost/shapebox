package machines

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
)

// Keep the operation blocked until its own context is canceled. No timing
// assumptions about the scheduler or database are needed to lose the review.
func TestUpgradeReportReviewLifetime(t *testing.T) {
	for _, phase := range []string{"lost", "detached", "duplicate"} {
		t.Run(phase, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
			defer stop()
			entered := make(chan struct{})
			exited := make(chan struct{})
			done := make(chan error, 1)
			end := time.Now().Add(5 * time.Second)
			store := func(step context.Context, r upgradeCompletionReview) error {
				defer close(exited)
				if bound, ok := step.Deadline(); !ok || !bound.Equal(end) {
					t.Error("observer deadline not bound to storage")
				}
				close(entered)
				<-step.Done()
				return step.Err()
			}
			review := func(step context.Context, _ enrollment.Node, raw []byte, commit upgradeReportCommit) error {
				locked, lose := context.WithDeadline(step, end)
				t.Cleanup(lose)
				digest := upgradeHistoryHash(raw)
				r := upgradeCompletionReview{ReviewUntil: end}
				go func() { done <- commit(locked, digest, r) }()
				select {
				case <-entered:
				case <-ctx.Done():
					t.Fatal("commit did not enter storage")
				}
				switch phase {
				case "lost":
					lose()
				case "detached":
					return nil // Returning with a commit in flight is a refusal.
				case "duplicate":
					if err := commit(locked, digest, r); !errors.Is(err, ErrConflict) {
						t.Fatal("concurrent second commit", err)
					}
				}
				return <-done
			}
			err := withUpgradeReportReview(ctx, enrollment.Node{}, []byte("report"), review, store)
			select {
			case <-exited:
			default:
				t.Fatal("storage still active after review")
			}
			if phase == "detached" {
				if !errors.Is(err, errUpgradeReportUnconfirmed) {
					t.Fatal("missing uncertain result", err)
				}
				err = <-done
			}
			if !errors.Is(err, context.Canceled) || ctx.Err() != nil {
				t.Fatal("review did not interrupt storage independently", err)
			}
		})
	}
}
