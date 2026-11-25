package hostruntime

import (
	"context"
	"time"
)

// receiptCommitAllowance bounds durable bookkeeping that follows a published
// receipt, such as the ownership commit of a retirement. The execution
// deadline no longer applies there (CKP-18); this local bound only keeps a
// stuck lock from holding the helper request forever.
const receiptCommitAllowance = 30 * time.Second

// receiptCompletionTime stamps an execution's completion and decides its
// deadline once, against that stamp, before the durable receipt is written
// (CKP-18). The deadline is the earlier of the context's and expires; a zero
// expires means the context's deadline only. After this returns nil, no
// deadline or cancellation may turn the receipt the caller publishes into a
// reported failure.
func receiptCompletionTime(ctx context.Context, expires time.Time) (time.Time, error) {
	completed := time.Now().UTC()
	deadline := expires
	if d, ok := ctx.Deadline(); ok && (deadline.IsZero() || d.Before(deadline)) {
		deadline = d
	}
	if !deadline.IsZero() && !completed.Before(deadline) {
		return time.Time{}, ErrRecoveryRequired
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	return completed, nil
}

// afterReceiptContext returns the context for durable work that completes an
// already published receipt. It keeps ctx's values but not its deadline or
// cancellation, and is bounded by receiptCommitAllowance instead.
func afterReceiptContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), receiptCommitAllowance)
}

// ExecutedReceipt is a durable receipt returned by an executor that decides
// replay inside its own execute call, with no separate preparation: the cold
// recovery, cold disposal, cold launch recovery, cold contained recovery and
// prelaunch abort executors (CKP-100). ExistingResultSHA256 is the replay
// marker, as in a preparation's ExistingResultSHA256. The executor sets it
// only when, under the locks of the same call, it returns a receipt it read
// from its own disk for the same command instead of one stamped in this call.
// It is never decoded from a request and never encoded into a response.
// Empty means fresh.
type ExecutedReceipt[R any] struct {
	Result               R
	ExistingResultSHA256 string
}

// Replayed reports whether the marker names exactly the returned receipt.
func (o ExecutedReceipt[R]) Replayed() bool {
	return o.ExistingResultSHA256 != "" && o.ExistingResultSHA256 == snapshotHash(o.Result)
}

func freshReceipt[R any](r R) ExecutedReceipt[R] { return ExecutedReceipt[R]{Result: r} }

// replayedReceipt marks r, a receipt the executor read from its own disk for
// the command it was called with, as a replay.
func replayedReceipt[R any](r R) ExecutedReceipt[R] {
	return ExecutedReceipt[R]{Result: r, ExistingResultSHA256: snapshotHash(r)}
}

// receiptHook runs an optional crash-injection hook; tests use it to place a
// deadline at an exact executor boundary.
func receiptHook(hook func(string) error, stage string) error {
	if hook == nil {
		return nil
	}
	return hook(stage)
}
