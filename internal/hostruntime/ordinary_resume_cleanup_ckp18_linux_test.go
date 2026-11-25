//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// CKP-18: the durable completion receipt, not the order in which the deadline
// and the response arrive, decides an ordinary cleanup's outcome.
func TestOrdinaryCleanupDeadlineOrderingAroundReceipt(t *testing.T) {
	for _, stage := range []string{"before_completion_time", "completion_stamped", "receipt_published"} {
		t.Run(stage, func(t *testing.T) {
			f, c := ordinaryCleanupDiskFixture(t)
			e := prepareOrdinaryCleanupDisk(t, f, c)
			ctx, expire := context.WithCancelCause(context.Background())
			defer expire(nil)
			reached := false
			result, err := f.executeOrdinaryResumeCleanup(ctx, e, func(s string) error {
				if s == stage {
					reached = true
					// The signed deadline ends here, synchronously for the
					// executor's derived work context.
					expire(context.DeadlineExceeded)
				}
				return nil
			})
			if !reached {
				t.Fatal("boundary not reached", err)
			}
			recorded, found, lookupErr := f.LookupOrdinaryResumeCleanup(context.Background(), c)
			if stage == "before_completion_time" {
				// Lost before the receipt: no receipt, no reported success,
				// and only an explicit repair may continue.
				if err == nil || found || lookupErr != nil {
					t.Fatal("deadline before completion committed", err, found, lookupErr)
				}
				retry := prepareOrdinaryCleanupDisk(t, f, c, OrdinaryResumeCleanupRepair{Generation: 1, OperationID: strings.Repeat("2f", 16), PriorExecutionSHA256: e.SHA256()})
				if r, err := f.ExecuteOrdinaryResumeCleanup(context.Background(), retry); err != nil || !retry.AcceptsResult(r) {
					t.Fatal("repair after deadline", err)
				}
				return
			}
			// Deadline between completion and publication, or after
			// publication: the durable receipt is the result.
			if err != nil || !e.AcceptsResult(result) {
				t.Fatal("durable cleanup reported failed after deadline", err)
			}
			if lookupErr != nil || !found || recorded.SHA256() != result.SHA256() {
				t.Fatal("returned result differs from durable receipt", found, lookupErr)
			}
			// Replay after the deadline: the same execution cannot run again
			// or be re-prepared; lookup keeps returning the recorded result.
			if _, err = f.ExecuteOrdinaryResumeCleanup(context.Background(), e); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("replayed execution not refused", err)
			}
			f = reopenOrdinaryCleanupFixture(t, f, c)
			now := time.Now().UTC()
			if _, err = f.PrepareOrdinaryResumeCleanup(context.Background(), OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("completed cleanup prepared again", err)
			}
			again, found, err := f.LookupOrdinaryResumeCleanup(context.Background(), c)
			if err != nil || !found || again.SHA256() != result.SHA256() {
				t.Fatal("replay lookup changed result", found, err)
			}
		})
	}
}
