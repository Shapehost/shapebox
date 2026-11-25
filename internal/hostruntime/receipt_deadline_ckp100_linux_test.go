//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// ckp100Executor runs one sibling family's executor against a real fixture.
type ckp100Executor struct {
	name string
	// before is the last crash-injection point before the completion stamp.
	before string
	// run executes with hook and returns the result digest and error, then a
	// lookup of the durable receipt and a replay of the same execution.
	run func(t *testing.T, ctx context.Context, hook func(string) error) (sha string, err error, lookup func() (string, bool, error), replay func() error)
}

// CKP-100: each sibling executor decides its deadline once, against the
// completion stamp, before its durable receipt. A deadline reached after the
// stamp (between it and the receipt, or after the receipt) does not turn the
// receipt into a reported failure; one reached before it leaves no receipt.
func TestSiblingExecutorsDecideDeadlineAtCompletionStamp(t *testing.T) {
	families := []ckp100Executor{
		{name: "resume_disposal", before: "objects_absent", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, error, func() (string, bool, error), func() error) {
			f, c := resumeDisposalFleetFixture(t, false)
			e := prepareDisposalFixture(t, f, c)
			r, err := f.disposeCheckpointResume(ctx, e, hook)
			return r.SHA256(), err, func() (string, bool, error) {
					got, found, err := f.LookupCheckpointResumeDisposal(context.Background(), c)
					return got.SHA256(), found, err
				}, func() error {
					_, err := f.DisposeCheckpointResume(context.Background(), e)
					return err
				}
		}},
		{name: "ambiguous_disposal", before: "objects_absent", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, error, func() (string, bool, error), func() error) {
			f, c, public := transitionAmbiguousDisposalFixture(t)
			e := prepareTransitionAmbiguousDisposalFixture(t, f, c, public)
			r, err := f.disposeTransitionAmbiguousCopy(ctx, e, hook)
			return r.SHA256(), err, func() (string, bool, error) {
					got, found, err := f.LookupTransitionAmbiguousDisposal(context.Background(), c)
					return got.SHA256(), found, err
				}, func() error {
					_, err := f.DisposeTransitionAmbiguousCopy(context.Background(), e)
					return err
				}
		}},
		{name: "transition_disposal", before: "objects_absent", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, error, func() (string, bool, error), func() error) {
			f, c := transitionDisposalFixture(t)
			e := prepareTransitionDisposalFixture(t, f, c)
			r, err := f.disposeTransitionCopy(ctx, e, hook)
			return r.SHA256(), err, func() (string, bool, error) {
					got, found, err := f.LookupTransitionDisposal(context.Background(), c)
					return got.SHA256(), found, err
				}, func() error {
					_, err := f.DisposeTransitionCopy(context.Background(), e)
					return err
				}
		}},
		{name: "predecessor_disposal", before: "objects_absent", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, error, func() (string, bool, error), func() error) {
			f, c := transitionPredecessorDiskFixture(t)
			e := prepareTransitionPredecessorFixture(t, f, c)
			r, err := f.disposeTransitionPredecessorCopy(ctx, e, hook)
			return r.SHA256(), err, func() (string, bool, error) {
					got, found, err := f.LookupTransitionPredecessorDisposal(context.Background(), c)
					return got.SHA256(), found, err
				}, func() error {
					_, err := f.DisposeTransitionPredecessorCopy(context.Background(), e)
					return err
				}
		}},
		{name: "ordinary_disposal", before: "objects_absent", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, error, func() (string, bool, error), func() error) {
			f, c := ordinaryDisposalDiskFixture(t)
			e := prepareOrdinaryDisposalDisk(t, f, c)
			r, err := f.executeOrdinaryResumeDisposal(ctx, e, hook)
			return r.SHA256(), err, func() (string, bool, error) {
					got, found, err := f.LookupOrdinaryResumeDisposal(context.Background(), c)
					return got.SHA256(), found, err
				}, func() error {
					_, err := f.ExecuteOrdinaryResumeDisposal(context.Background(), e)
					return err
				}
		}},
		{name: "ordinary_recovery", before: "resources_drained", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, error, func() (string, bool, error), func() error) {
			f, c, public := ordinaryRecoveryDiskFixture(t)
			e := prepareOrdinaryDisk(t, f, c, public)
			r, err := f.executeOrdinaryResumeRecovery(ctx, e, hook)
			return r.SHA256(), err, func() (string, bool, error) {
					got, found, err := f.LookupOrdinaryResumeRecovery(context.Background(), c)
					return got.SHA256(), found, err
				}, func() error {
					_, err := f.ExecuteOrdinaryResumeRecovery(context.Background(), e)
					return err
				}
		}},
		{name: "recovery_repair", before: "resources_drained", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, error, func() (string, bool, error), func() error) {
			f, c, public := ordinaryRecoveryDiskFixture(t)
			original := prepareOrdinaryDisk(t, f, c, public)
			if _, err := f.executeOrdinaryResumeRecovery(context.Background(), original, func(p string) error {
				if p == "execution_intent_published" {
					return ErrRecoveryRequired
				}
				return nil
			}); err == nil {
				t.Fatal("original interruption not reached")
			}
			q := repairDiskCommand(c, 1, strings.Repeat("8", 32), "", original.SHA256())
			e := prepareRepairDisk(t, f, q, public, time.Minute)
			r, err := f.executeOrdinaryResumeRecoveryRepair(ctx, e, hook)
			return r.SHA256(), err, func() (string, bool, error) {
					got, found, err := f.LookupOrdinaryResumeRecoveryRepair(context.Background(), q)
					return got.SHA256(), found, err
				}, func() error {
					_, err := f.ExecuteOrdinaryResumeRecoveryRepair(context.Background(), e)
					return err
				}
		}},
		{name: "resume_retirement", before: "quarantine_renamed", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, error, func() (string, bool, error), func() error) {
			f, c := claimedRetirementFleetFixture(t)
			e := prepareClaimedFixture(t, f, c)
			r, err := f.retireCheckpointResume(ctx, e, hook)
			return r.SHA256(), err, func() (string, bool, error) {
					got, found, err := f.LookupCheckpointResumeRetirement(context.Background(), c)
					return got.SHA256(), found, err
				}, func() error {
					_, err := f.RetireCheckpointResume(context.Background(), e)
					return err
				}
		}},
		{name: "transition_ambiguous", before: "quarantine_renamed", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, error, func() (string, bool, error), func() error) {
			f, c, public := transitionAmbiguousFixture(t)
			e := prepareTransitionAmbiguousFixture(t, f, c, public)
			r, err := f.executeTransitionAmbiguous(ctx, e, hook)
			return r.SHA256(), err, func() (string, bool, error) {
					got, found, err := f.LookupTransitionAmbiguous(context.Background(), c)
					return got.SHA256(), found, err
				}, func() error {
					_, err := f.ExecuteTransitionAmbiguous(context.Background(), e)
					return err
				}
		}},
		{name: "transition_terminal_never", before: "quarantine_renamed", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, error, func() (string, bool, error), func() error) {
			f, c := transitionNeverFixture(t)
			e := prepareTransitionNeverFixture(t, f, c)
			r, err := f.executeTransitionNeverTerminal(ctx, e, hook)
			return r.SHA256(), err, func() (string, bool, error) {
					got, found, err := f.LookupTransitionTerminal(context.Background(), c)
					return got.SHA256(), found, err
				}, func() error {
					_, err := f.ExecuteTransitionTerminal(context.Background(), e)
					return err
				}
		}},
	}
	for _, family := range families {
		for _, stage := range []string{family.before, "completion_stamped", "receipt_published"} {
			t.Run(family.name+"/"+stage, func(t *testing.T) {
				ctx, expire := context.WithCancelCause(context.Background())
				defer expire(nil)
				reached := false
				sha, err, lookup, replay := family.run(t, ctx, func(s string) error {
					if s == stage {
						reached = true
						// The signed deadline ends here, synchronously.
						expire(context.DeadlineExceeded)
					}
					return nil
				})
				if !reached {
					t.Fatal("boundary not reached", err)
				}
				recorded, found, lookupErr := lookup()
				if stage == family.before {
					// Lost before the receipt: no receipt, no reported success.
					if err == nil || found || lookupErr != nil {
						t.Fatal("deadline before completion committed", err, found, lookupErr)
					}
					return
				}
				// Deadline between the stamp and the receipt, or after the
				// receipt: the durable receipt is the result.
				if err != nil || sha == "" {
					t.Fatal("durable receipt reported failed after deadline", err)
				}
				if lookupErr != nil || !found || recorded != sha {
					t.Fatal("returned result differs from durable receipt", found, lookupErr)
				}
				// Replay after the deadline: the same execution cannot run
				// again, and lookup keeps returning the recorded result.
				if err = replay(); !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("replayed execution not refused", err)
				}
				again, found, err := lookup()
				if err != nil || !found || again != sha {
					t.Fatal("replay lookup changed result", found, err)
				}
			})
		}
	}
}
