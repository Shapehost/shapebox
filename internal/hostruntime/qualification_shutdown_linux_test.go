package hostruntime

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// Two completed journal pairs alone do not distinguish idle shutdown from
// cancellation during a later admission, before it creates a third intent.
func TestQualificationCloseAfterTwoSmokes(t *testing.T) {
	for _, name := range []string{"idle", "third-admission"} {
		t.Run(name, func(t *testing.T) {
			f := laneTestFleet(t)
			_, runner := fixture(t)
			policy := func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }
			executions := 0
			execute := func(ctx context.Context, p Profile, id string, _ PolicyObserver) (Receipt, error) {
				executions++
				return run(ctx, p, id, runner, fixedGeneration)
			}
			ids := []string{strings.Repeat("1", 32), strings.Repeat("2", 32)}
			for _, id := range ids {
				receipt, err := f.runQualification(t.Context(), id, policy, execute)
				if err != nil || !receipt.Success || receipt.OperationID != id {
					t.Fatal("qualification", id, err)
				}
			}
			lane := f.qualification
			checkJournal := func() {
				t.Helper()
				records, err := scanJournal(t.Context(), filepath.Join(lane.profile.Workspace, "operations"), false, true, journalScopeOf(lane.profile))
				if err != nil {
					t.Fatal(err)
				}
				if len(records.Receipts) != 2 || len(records.Retiring) != 0 || len(records.Fences) != 0 || executions != 2 || runner.calls != 2 {
					t.Fatal("expected exactly two completed pairs without retirement or fencing")
				}
				for _, id := range ids {
					if !records.Receipts[id].Success {
						t.Fatal("lost successful receipt", id)
					}
				}
			}
			checkJournal()
			interrupted := name == "third-admission"
			if interrupted {
				// The fleet lifetime context is canceled by the service signal.
				// Trigger it inside the residue probe, after admission scanned both
				// journal pairs. The request context itself remains live.
				lane.residue = func(ctx context.Context, _ Profile) error {
					f.cancel()
					return ctx.Err()
				}
				_, err := f.runQualification(t.Context(), strings.Repeat("3", 32), policy, execute)
				if !errors.Is(err, context.Canceled) || lane.done != nil || !lane.blocked {
					t.Fatal("expected a canceled admission before execution", err)
				}
			} else {
				f.cancel()
			}
			err := f.Close()
			if interrupted {
				const diagnostic = "qualification blocked (admission residue canceled): smoke recovery required"
				if !errors.Is(err, ErrRecoveryRequired) || err.Error() != diagnostic {
					t.Fatal("unexpected refusal", err)
				}
			} else if err != nil {
				t.Fatal("idle shutdown", err)
			}
			lease, lockErr := persistentLock(f.p.Workspace)
			if lease != nil {
				lease.Close()
			}
			if interrupted && !errors.Is(lockErr, ErrBusy) || !interrupted && lockErr != nil {
				t.Fatal("unexpected workspace lease after close", lockErr)
			}
			checkJournal()
		})
	}
}
