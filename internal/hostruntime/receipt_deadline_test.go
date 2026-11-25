package hostruntime

import (
	"context"
	"errors"
	"testing"
	"time"
)

// CKP-100: the one deadline decision before a durable receipt, used by every
// executor that publishes one, including the transition collect, cleanup and
// dead-exit terminal executors that have no crash-injection hooks.
func TestReceiptCompletionTimeDecidesDeadlineOnce(t *testing.T) {
	now := time.Now().UTC()
	open := context.Background()
	expired, cancel := context.WithDeadline(open, now.Add(-time.Millisecond))
	defer cancel()
	later, cancelLater := context.WithDeadline(open, now.Add(time.Hour))
	defer cancelLater()
	cancelled, stop := context.WithCancel(open)
	stop()
	for _, c := range []struct {
		name    string
		ctx     context.Context
		expires time.Time
		ok      bool
	}{
		{"inside_preparation", open, now.Add(time.Minute), true},
		{"at_preparation_expiry", open, now, false},
		{"after_preparation_expiry", open, now.Add(-time.Millisecond), false},
		{"context_deadline_passed", expired, now.Add(time.Minute), false},
		{"earlier_preparation_wins", later, now.Add(-time.Millisecond), false},
		{"context_deadline_only", later, time.Time{}, true},
		{"context_deadline_only_passed", expired, time.Time{}, false},
		{"no_deadline", open, time.Time{}, true},
		{"cancelled", cancelled, now.Add(time.Minute), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			stamp, err := receiptCompletionTime(c.ctx, c.expires)
			if c.ok != (err == nil) {
				t.Fatal("deadline decision", err)
			}
			if c.ok && (stamp.IsZero() || stamp.Location() != time.UTC || stamp.Before(now)) {
				t.Fatal("completion stamp", stamp)
			}
			if !c.ok && !stamp.IsZero() {
				t.Fatal("refused stamp returned", stamp)
			}
		})
	}
}

// Work that completes an already published receipt keeps the request's values
// but not its deadline or cancellation, and has its own bound.
func TestAfterReceiptContextOutlivesExecutionDeadline(t *testing.T) {
	type key struct{}
	parent, cancel := context.WithCancelCause(context.WithValue(context.Background(), key{}, "kept"))
	commit, done := afterReceiptContext(parent)
	defer done()
	cancel(context.DeadlineExceeded)
	if commit.Err() != nil || commit.Value(key{}) != "kept" {
		t.Fatal("published receipt's completion inherited the execution deadline", commit.Err())
	}
	deadline, ok := commit.Deadline()
	if !ok || time.Until(deadline) > receiptCommitAllowance || time.Until(deadline) < receiptCommitAllowance-time.Minute {
		t.Fatal("completion allowance", deadline, ok)
	}
	if errors.Is(parent.Err(), context.Canceled) == false {
		t.Fatal("parent not cancelled")
	}
}
