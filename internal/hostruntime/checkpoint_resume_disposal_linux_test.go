//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resumeDisposalFleetFixture(t *testing.T, empty bool) (*PersistentFleet, CheckpointResumeDisposalCommand) {
	t.Helper()
	f, c := claimedRetirementFleetFixture(t)
	if empty {
		path := filepath.Join(f.dir, c.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-disks", c.Resume.Identity.OperationID)
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
	execution := prepareClaimedFixture(t, f, c)
	retired, err := f.RetireCheckpointResume(context.Background(), execution)
	if err != nil {
		t.Fatal(err)
	}
	disposal := CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("b", 32), Retirement: retired, IssuedAt: time.Now().UTC()}
	if !disposal.Valid() {
		t.Fatal("invalid disposal fixture")
	}
	return f, disposal
}
func prepareDisposalFixture(t *testing.T, f *PersistentFleet, c CheckpointResumeDisposalCommand) CheckpointResumeDisposalExecution {
	t.Helper()
	now := time.Now().UTC()
	q := CheckpointResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
	p, err := f.PrepareCheckpointResumeDisposal(context.Background(), q)
	if err != nil {
		t.Fatal("disposal prepare", err)
	}
	return CheckpointResumeDisposalExecution{Command: c, Preparation: p}
}
func TestResumeDisposalExactCopyAndReplayBoundaries(t *testing.T) {
	for _, boundary := range []string{"none", "intent_published", "before_unlink_partial-memory.bin", "after_unlink_partial-memory.bin", "before_unlink_.", "after_unlink_.", "objects_absent", "receipt_published"} {
		t.Run(boundary, func(t *testing.T) {
			f, c := resumeDisposalFleetFixture(t, false)
			root := filepath.Join(f.dir, c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID)
			sentinel := filepath.Join(root, "checkpoint-resume-quarantine", strings.Repeat("9", 32))
			if err := os.Mkdir(sentinel, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sentinel, "untouched"), []byte("other allocation"), 0600); err != nil {
				t.Fatal(err)
			}
			before, err := readCheckpointProjection(context.Background(), f.managers[c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID].p)
			if err != nil {
				t.Fatal(err)
			}
			execution := prepareDisposalFixture(t, f, c)
			stop := errors.New("durable interruption")
			result, err := f.disposeCheckpointResume(context.Background(), execution, func(point string) error {
				if point == boundary {
					return stop
				}
				return nil
			})
			if boundary == "none" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, stop) {
				t.Fatal("boundary not reached", err)
			}
			if err != nil {
				var found bool
				result, found, err = f.LookupCheckpointResumeDisposal(context.Background(), c)
				if err != nil {
					t.Fatal(err)
				}
				if !found {
					execution = prepareDisposalFixture(t, f, c)
					result, err = f.DisposeCheckpointResume(context.Background(), execution)
					if err != nil {
						t.Fatal("repair", err)
					}
				}
			}
			if !result.ValidFor(c) {
				t.Fatal("invalid disposal result")
			}
			replay, found, err := f.LookupCheckpointResumeDisposal(context.Background(), c)
			if err != nil || !found || replay.SHA256() != result.SHA256() {
				t.Fatal("replay", err)
			}
			raw, err := os.ReadFile(filepath.Join(sentinel, "untouched"))
			if err != nil || string(raw) != "other allocation" {
				t.Fatal("sibling altered", err)
			}
			store, err := checkpoint.Open(filepath.Join(root, "checkpoint-artifacts"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = store.Verify(context.Background(), c.Retirement.Command.Resume.Manifest.CheckpointID, c.Retirement.Command.Resume.ManifestSHA256); err != nil {
				t.Fatal("source checkpoint altered", err)
			}
			store.Close()
			after, err := readCheckpointProjection(context.Background(), f.managers[c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID].p)
			if err != nil || before.diskMiB-after.diskMiB != c.CopyBudgetMiB() {
				t.Fatal("incorrect released charge", before.diskMiB, after.diskMiB, err)
			}
		})
	}
}
func TestResumeDisposalAbsentOrForeignWithoutIntentRefused(t *testing.T) {
	for _, kind := range []string{"absent", "foreign", "hardlink", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			f, c := resumeDisposalFleetFixture(t, false)
			root := filepath.Join(f.dir, c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID)
			path := filepath.Join(root, "checkpoint-resume-quarantine", c.Retirement.Command.Resume.Identity.OperationID)
			switch kind {
			case "absent":
				if err := os.Rename(path, path+".preserved"); err != nil {
					t.Fatal(err)
				}
			case "foreign":
				if err := os.WriteFile(filepath.Join(path, "foreign"), []byte("never delete"), 0600); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(filepath.Join(path, "partial-memory.bin"), filepath.Join(path, "alias")); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("/", filepath.Join(path, "alias")); err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now().UTC()
			if _, err := f.PrepareCheckpointResumeDisposal(context.Background(), CheckpointResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}); err == nil {
				t.Fatal("unproven disposal admitted")
			}
			if _, err := os.Lstat(filepath.Join(root, "checkpoint-resume-disposals")); !os.IsNotExist(err) {
				t.Fatal("preparation mutated disposal journal", err)
			}
		})
	}
}
func TestResumeDisposalEmptyOriginalInventory(t *testing.T) {
	f, c := resumeDisposalFleetFixture(t, true)
	execution := prepareDisposalFixture(t, f, c)
	result, err := f.DisposeCheckpointResume(context.Background(), execution)
	if err != nil || !result.ValidFor(c) || result.ReleasedCopyDiskMiB != c.CopyBudgetMiB() {
		t.Fatal("empty reserved copy", err)
	}
}
