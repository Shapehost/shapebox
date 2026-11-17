//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
)

// receiptDeadlinePath drives one deadline-bound executor whose terminal receipt
// is published before the post-publication boundary.
type receiptDeadlinePath struct {
	name string
	// open prepares a fresh fixture and returns its workspace, an execution
	// runner, an exact receipt lookup and the first post-intent boundary name.
	open func(t *testing.T) (workspace string, run func(context.Context, func(string) error) (string, error), lookup func() (string, bool, error), intent string)
}

var receiptDeadlinePaths = []receiptDeadlinePath{
	{"ordinary-resume-cleanup", func(t *testing.T) (string, func(context.Context, func(string) error) (string, error), func() (string, bool, error), string) {
		f, c := ordinaryCleanupDiskFixture(t)
		e := prepareOrdinaryCleanupDisk(t, f, c)
		run := func(ctx context.Context, hook func(string) error) (string, error) {
			r, err := f.executeOrdinaryResumeCleanup(ctx, e, hook)
			if err == nil && !e.AcceptsResult(r) {
				t.Fatal("unaccepted cleanup receipt")
			}
			return r.SHA256(), err
		}
		lookup := func() (string, bool, error) {
			r, found, err := f.LookupOrdinaryResumeCleanup(context.Background(), c)
			return r.SHA256(), found, err
		}
		return f.managers[c.DiskOwnerOperationID].p.Workspace, run, lookup, "execution_intent_published"
	}},
	{"ordinary-resume-disposal", func(t *testing.T) (string, func(context.Context, func(string) error) (string, error), func() (string, bool, error), string) {
		f, c := ordinaryDisposalDiskFixture(t)
		e := prepareOrdinaryDisposalDisk(t, f, c)
		run := func(ctx context.Context, hook func(string) error) (string, error) {
			r, err := f.executeOrdinaryResumeDisposal(ctx, e, hook)
			if err == nil && !e.AcceptsResult(r) {
				t.Fatal("unaccepted disposal receipt")
			}
			return r.SHA256(), err
		}
		lookup := func() (string, bool, error) {
			r, found, err := f.LookupOrdinaryResumeDisposal(context.Background(), c)
			return r.SHA256(), found, err
		}
		return f.managers[c.Recovery.Command.Resume.Manifest.Source.DiskOwnerOperationID].p.Workspace, run, lookup, "execution_intent_published"
	}},
	{"checkpoint-resume-disposal", func(t *testing.T) (string, func(context.Context, func(string) error) (string, error), func() (string, bool, error), string) {
		f, c := resumeDisposalFleetFixture(t, false)
		e := prepareDisposalFixture(t, f, c)
		run := func(ctx context.Context, hook func(string) error) (string, error) {
			r, err := f.disposeCheckpointResume(ctx, e, hook)
			if err == nil && !e.AcceptsResult(r) {
				t.Fatal("unaccepted resume disposal receipt")
			}
			return r.SHA256(), err
		}
		lookup := func() (string, bool, error) {
			r, found, err := f.LookupCheckpointResumeDisposal(context.Background(), c)
			return r.SHA256(), found, err
		}
		return f.managers[c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID].p.Workspace, run, lookup, "intent_published"
	}},
	{"transition-disposal", func(t *testing.T) (string, func(context.Context, func(string) error) (string, error), func() (string, bool, error), string) {
		f, c := transitionDisposalFixture(t)
		e := prepareTransitionDisposalFixture(t, f, c)
		run := func(ctx context.Context, hook func(string) error) (string, error) {
			r, err := f.disposeTransitionCopy(ctx, e, hook)
			if err == nil && !e.AcceptsResult(r) {
				t.Fatal("unaccepted transition disposal receipt")
			}
			return r.SHA256(), err
		}
		lookup := func() (string, bool, error) {
			r, found, err := f.LookupTransitionDisposal(context.Background(), c)
			return r.SHA256(), found, err
		}
		return f.managers[c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID].p.Workspace, run, lookup, "intent_published"
	}},
	{"transition-predecessor-disposal", func(t *testing.T) (string, func(context.Context, func(string) error) (string, error), func() (string, bool, error), string) {
		f, c := transitionPredecessorDiskFixture(t)
		e := prepareTransitionPredecessorFixture(t, f, c)
		run := func(ctx context.Context, hook func(string) error) (string, error) {
			r, err := f.disposeTransitionPredecessorCopy(ctx, e, hook)
			if err == nil && !e.AcceptsResult(r) {
				t.Fatal("unaccepted predecessor disposal receipt")
			}
			return r.SHA256(), err
		}
		lookup := func() (string, bool, error) {
			r, found, err := f.LookupTransitionPredecessorDisposal(context.Background(), c)
			return r.SHA256(), found, err
		}
		return f.managers[c.Transition.Manifest.Source.DiskOwnerOperationID].p.Workspace, run, lookup, "intent_published"
	}},
	{"transition-ambiguous-disposal", func(t *testing.T) (string, func(context.Context, func(string) error) (string, error), func() (string, bool, error), string) {
		f, c, public := transitionAmbiguousDisposalFixture(t)
		e := prepareTransitionAmbiguousDisposalFixture(t, f, c, public)
		run := func(ctx context.Context, hook func(string) error) (string, error) {
			r, err := f.disposeTransitionAmbiguousCopy(ctx, e, hook)
			if err == nil && !e.AcceptsResult(r) {
				t.Fatal("unaccepted ambiguous disposal receipt")
			}
			return r.SHA256(), err
		}
		lookup := func() (string, bool, error) {
			r, found, err := f.LookupTransitionAmbiguousDisposal(context.Background(), c)
			return r.SHA256(), found, err
		}
		return f.managers[c.Retirement.Command.Execution.Request.Command.Manifest.Source.DiskOwnerOperationID].p.Workspace, run, lookup, "intent_published"
	}},
}

func receiptDeadlineInventory(t *testing.T, root string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out[path] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestCommittedReceiptSurvivesDeadlineAfterPublication covers every executor
// whose post-publication boundary previously consulted the execution deadline.
func TestCommittedReceiptSurvivesDeadlineAfterPublication(t *testing.T) {
	for _, path := range receiptDeadlinePaths {
		t.Run(path.name, func(t *testing.T) {
			t.Run("deadline_after_receipt_returns_receipt", func(t *testing.T) {
				_, run, lookup, _ := path.open(t)
				ctx, expire := context.WithCancel(context.Background())
				defer expire()
				var stages []string
				got, err := run(ctx, func(stage string) error {
					stages = append(stages, stage)
					if stage == "receipt_published" {
						// The execution window closes after the receipt is durable.
						expire()
						<-ctx.Done()
					}
					return nil
				})
				if err != nil || got == "" {
					t.Fatalf("committed receipt converted to failure: %v stages=%v", err, stages)
				}
				if len(stages) == 0 || stages[len(stages)-1] != "receipt_published" {
					t.Fatalf("receipt boundary not reached last: %v", stages)
				}
				replay, found, err := lookup()
				if err != nil || !found || replay != got {
					t.Fatal("lookup differs from returned receipt", found, err)
				}
				// The session is consumed; a second delivery cannot re-execute.
				if _, err = run(context.Background(), nil); err == nil {
					t.Fatal("committed execution ran again")
				}
				if again, found, err := lookup(); err != nil || !found || again != got {
					t.Fatal("replay changed committed receipt", found, err)
				}
			})
			t.Run("deadline_before_mutation_refuses", func(t *testing.T) {
				workspace, run, lookup, intent := path.open(t)
				before := receiptDeadlineInventory(t, workspace)
				ctx, expire := context.WithCancel(context.Background())
				defer expire()
				var after []string
				expired := false
				_, err := run(ctx, func(stage string) error {
					if expired {
						after = append(after, stage)
					}
					if stage == intent {
						expire()
						<-ctx.Done()
						expired = true
					}
					return nil
				})
				if !expired {
					t.Fatal("intent boundary not reached")
				}
				if err == nil || !errors.Is(err, context.Canceled) && !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("expired execution continued: %v", err)
				}
				if len(after) != 0 {
					t.Fatalf("mutation boundaries reached after expiry: %v", after)
				}
				current := receiptDeadlineInventory(t, workspace)
				for p := range before {
					if !current[p] {
						t.Fatalf("payload mutated after expiry: %s", p)
					}
				}
				if _, found, err := lookup(); err != nil || found {
					t.Fatal("expired execution committed a receipt", found, err)
				}
			})
		})
	}
}
