package hostruntime

import (
	"context"
	"time"
)

// receiptCompletionTime stamps a protected terminal receipt only while the
// execution window that authorized its mutations is still open. Every receipt
// published by a deadline-bound executor therefore carries a completion time
// strictly before that deadline, so result acceptance can be judged against the
// receipt's own completion instant instead of the response instant.
//
// Once the receipt is durable, executors must not convert it into an error
// merely because the deadline has passed since publication: the committed
// result is returned unchanged and exact lookup returns the same receipt.
// Deadline checks before and between mutation steps are unaffected.
func receiptCompletionTime(ctx context.Context) (time.Time, error) {
	now := time.Now()
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	if deadline, ok := ctx.Deadline(); ok && !now.Before(deadline) {
		return time.Time{}, ErrRecoveryRequired
	}
	return now, nil
}

// receiptPublished reports the post-publication boundary to test hooks only.
// It deliberately does not consult the execution deadline: the receipt is
// already durable and represents committed work.
func receiptPublished(hook func(string) error) error {
	if hook == nil {
		return nil
	}
	return hook("receipt_published")
}
