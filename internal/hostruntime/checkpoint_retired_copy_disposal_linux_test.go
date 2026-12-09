//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// treeDigest maps every entry under dir to its type, mode, owner, inode and
// content digest, so a test can prove a live tree was not touched (not even
// replaced by an identical copy).
func treeDigest(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("no stat")
		}
		entry := fmt.Sprintf("%s %d:%d ino=%d", info.Mode().String(), st.Uid, st.Gid, st.Ino)
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(raw)
			entry += " " + hex.EncodeToString(sum[:])
		}
		out[rel] = entry
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRetainedRetiredCopyDisposalWhileRetryRuns is the CKP-20 host state: a
// never-launched attempt was retired and its partial copy quarantined, then
// the version 2 retry launched and is running. The production disposal
// executor removes the retained copy while the retry runs, at every durable
// boundary with crash/lost-response recovery by typed lookup or same-command
// repair, releases exactly one copy budget from the host projection, and
// leaves the retry's copy, its claimed ownership and the retirement history
// intact. The resulting root is still an acceptable reboot inventory.
func TestRetainedRetiredCopyDisposalWhileRetryRuns(t *testing.T) {
	for _, boundary := range []string{"none", "lost_response", "intent_published", "after_unlink_partial-memory.bin", "objects_absent", "completion_stamped", "receipt_published"} {
		t.Run(boundary, func(t *testing.T) {
			ctx := context.Background()
			f := newRetiredResumeInventory(t, false, false)
			retry := f.launchRetry(t)
			id := f.id()
			quarantine := filepath.Join(f.base(), "checkpoint-resume-quarantine", id)
			if _, err := os.Lstat(quarantine); err != nil {
				t.Fatal("retained copy not quarantined", err)
			}
			live := filepath.Join(f.base(), "persistent-disks", retry.Identity.OperationID)
			liveBefore := treeDigest(t, live)
			m := f.retired.Command.Resume.Manifest
			store, err := checkpoint.OpenReader(filepath.Join(f.base(), "checkpoint-artifacts"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			ownership, err := store.Ownership(ctx, m.CheckpointID, m.SHA256())
			if err != nil || ownership.Phase != "resume_running" || ownership.Resume == nil || ownership.Resume.OperationID != retry.Identity.OperationID || len(ownership.RetiredAttempts) != 1 || ownership.RetiredAttempts[0] != f.retired.StoreRetirement() {
				t.Fatalf("retry ownership: %+v %v", ownership, err)
			}
			owner, done, _, err := f.fleet.checkpointPrelaunchManager(ctx, f.retired.Command.Resume)
			if err != nil {
				t.Fatal("owner manager beside the live retry", err)
			}
			done()
			p := owner.p
			before, err := readCheckpointProjection(ctx, p)
			if err != nil {
				t.Fatal(err)
			}

			c := CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("7", 32), Retirement: f.retired, IssuedAt: time.Now().UTC()}
			if !c.Valid() {
				t.Fatal("invalid disposal command")
			}
			if _, found, err := f.fleet.LookupCheckpointResumeDisposal(ctx, c); err != nil || found {
				t.Fatal("receipt before disposal", found, err)
			}
			execution := prepareDisposalFixture(t, f.fleet, c)
			stop := errors.New("durable interruption")
			result, err := f.fleet.disposeCheckpointResume(ctx, execution, func(point string) error {
				if point == boundary {
					return stop
				}
				return nil
			})
			switch boundary {
			case "none":
				if err != nil {
					t.Fatal(err)
				}
			case "lost_response":
				// The executor finished but the reply was lost: the node only
				// looks the receipt up, it never runs the executor again.
				if err != nil {
					t.Fatal(err)
				}
				got, found, err := f.fleet.LookupCheckpointResumeDisposal(ctx, c)
				if err != nil || !found || got.SHA256() != result.SHA256() {
					t.Fatal("lost response lookup", found, err)
				}
			default:
				if !errors.Is(err, stop) {
					t.Fatal("boundary not reached", err)
				}
				var found bool
				result, found, err = f.fleet.LookupCheckpointResumeDisposal(ctx, c)
				if err != nil {
					t.Fatal(err)
				}
				if found != (boundary == "receipt_published") {
					t.Fatal("receipt lookup disagrees with the boundary", found)
				}
				if !found {
					repair := prepareDisposalFixture(t, f.fleet, c)
					if repair.Preparation.ExistingResultSHA256 != "" {
						t.Fatal("repair saw a receipt that lookup did not")
					}
					if result, err = f.fleet.DisposeCheckpointResume(ctx, repair); err != nil {
						t.Fatal("same-command repair", err)
					}
				}
			}
			if !result.ValidFor(c) || result.ReleasedCopyDiskMiB != c.CopyBudgetMiB() {
				t.Fatal("invalid disposal receipt")
			}
			// A replayed preparation binds the published receipt; executing it
			// returns that receipt unchanged.
			replay := prepareDisposalFixture(t, f.fleet, c)
			if replay.Preparation.ExistingResultSHA256 != result.SHA256() {
				t.Fatal("replay preparation lost the receipt")
			}
			again, err := f.fleet.DisposeCheckpointResume(ctx, replay)
			if err != nil || again.SHA256() != result.SHA256() {
				t.Fatal("replay changed the receipt", err)
			}
			if _, err := os.Lstat(quarantine); !os.IsNotExist(err) {
				t.Fatal("retained copy still present", err)
			}
			if after := treeDigest(t, live); len(after) != len(liveBefore) {
				t.Fatal("live retry copy changed")
			} else {
				for k, v := range liveBefore {
					if after[k] != v {
						t.Fatal("live retry copy changed", k)
					}
				}
			}
			now, err := store.Ownership(ctx, m.CheckpointID, m.SHA256())
			if err != nil || now.Revision != ownership.Revision || now.Phase != "resume_running" || *now.Resume != *ownership.Resume || *now.Runtime != *ownership.Runtime || len(now.RetiredAttempts) != 1 || now.RetiredAttempts[0] != ownership.RetiredAttempts[0] {
				t.Fatalf("disposal changed the retry ownership: %+v %v", now, err)
			}
			if _, err = store.Verify(ctx, m.CheckpointID, m.SHA256()); err != nil {
				t.Fatal("source checkpoint altered", err)
			}
			after, err := readCheckpointProjection(ctx, p)
			if err != nil || before.diskMiB-after.diskMiB != c.CopyBudgetMiB() {
				t.Fatal("incorrect released charge", before.diskMiB, after.diskMiB, err)
			}
			if _, err = InspectRecoveryInventory(ctx, f.q); err != nil {
				t.Fatal("reboot inventory refused the disposed copy beside the live retry", err)
			}
		})
	}
}
