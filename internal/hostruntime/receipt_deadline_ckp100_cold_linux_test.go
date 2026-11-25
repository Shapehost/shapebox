//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// ckp100CopyWithoutReflink lets cold fixtures allocate their target disks
// where the workspace has no FICLONE (tmpfs, ext4) by copying the bytes. Only
// fixture preparation clones; no executor under test does. The tests that
// use it are not parallel, so no parallel test observes the substitution.
func ckp100CopyWithoutReflink(t *testing.T) {
	t.Helper()
	clone := checkpointColdDiskClone
	checkpointColdDiskClone = func(dst, src int) error {
		e := clone(dst, src)
		if !errors.Is(e, unix.EOPNOTSUPP) && !errors.Is(e, unix.EXDEV) && !errors.Is(e, unix.EINVAL) {
			return e
		}
		buf := make([]byte, 1<<20)
		for off := int64(0); ; {
			n, e := unix.Pread(src, buf, off)
			if n > 0 {
				if _, e := unix.Pwrite(dst, buf[:n], off); e != nil {
					return e
				}
				off += int64(n)
			}
			if e != nil || n == 0 {
				return e
			}
		}
	}
	t.Cleanup(func() { checkpointColdDiskClone = clone })
}

// ckp100ColdExecutor runs one cold or prelaunch-abort executor against a real
// fixture. run executes with hook and returns the result digest, its replay
// marker and error; lookup reads the durable receipt; again runs the same
// command once more under ctx; lose removes the published source receipt so
// that only the executor's own target receipt remains, or is nil.
type ckp100ColdExecutor struct {
	name string
	run  func(t *testing.T, ctx context.Context, hook func(string) error) (sha, marker string, err error, lookup func() (string, bool, error), again func(context.Context) (string, string, error), lose func())
}

func ckp100Outcome[R any](o ExecutedReceipt[R], err error) (string, string, error) {
	if err != nil {
		return "", o.ExistingResultSHA256, err
	}
	return snapshotHash(o.Result), o.ExistingResultSHA256, nil
}

func ckp100Lookup[R any](r R, found bool, err error) (string, bool, error) {
	if err != nil || !found {
		return "", found, err
	}
	return snapshotHash(r), true, nil
}

func ckp100RemoveSource(t *testing.T, f *PersistentFleet, c CheckpointColdRecoveryCommand, suffix string) func() {
	return func() {
		p := filepath.Join(f.dir, c.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-checkpoints", c.Identity.OperationID+suffix)
		if e := os.Remove(p); e != nil {
			t.Fatal(e)
		}
	}
}

// CKP-100: the cold and prelaunch-abort executors decide their deadline once,
// against the completion stamp, before the durable receipt, and mark a
// receipt they replay from their own disk for the same command. A fresh
// receipt carries no marker; a replay carries exactly its digest.
func TestColdAndAbortExecutorsDecideDeadlineAtStampAndMarkReplays(t *testing.T) {
	ckp100CopyWithoutReflink(t)
	families := []ckp100ColdExecutor{
		{name: "prelaunch_abort", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, string, error, func() (string, bool, error), func(context.Context) (string, string, error), func()) {
			m, c := prelaunchManagerFixture(t)
			observe := func(context.Context, Profile) (checkpoint.Compatibility, error) {
				return c.Resume.CurrentCompatibility, nil
			}
			sha, marker, err := ckp100Outcome(m.abortCheckpointReceipt(ctx, c, observe, hook))
			return sha, marker, err, func() (string, bool, error) {
					return ckp100Lookup(m.LookupCheckpointAbort(context.Background(), c))
				}, func(ctx context.Context) (string, string, error) {
					return ckp100Outcome(m.abortCheckpointReceipt(ctx, c, observe, nil))
				}, nil
		}},
		{name: "cold_disposal_unallocated", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, string, error, func() (string, bool, error), func(context.Context) (string, string, error), func()) {
			f, c := coldDisposalFleetFixture(t)
			sha, marker, err := ckp100Outcome(f.disposeCheckpointColdReceipt(ctx, c, disposalObserve(c), hook))
			return sha, marker, err, func() (string, bool, error) {
					return ckp100Lookup(f.LookupCheckpointColdDisposal(context.Background(), c))
				}, func(ctx context.Context) (string, string, error) {
					return ckp100Outcome(f.disposeCheckpointColdReceipt(ctx, c, disposalObserve(c), nil))
				}, nil
		}},
		{name: "cold_disposal_allocated", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, string, error, func() (string, bool, error), func(context.Context) (string, string, error), func()) {
			f, c, _ := coldAllocatedFixture(t)
			sha, marker, err := ckp100Outcome(f.disposeCheckpointColdReceipt(ctx, c, disposalObserve(c), hook))
			return sha, marker, err, func() (string, bool, error) {
					return ckp100Lookup(f.LookupCheckpointColdDisposal(context.Background(), c))
				}, func(ctx context.Context) (string, string, error) {
					return ckp100Outcome(f.disposeCheckpointColdReceipt(ctx, c, disposalObserve(c), nil))
				}, ckp100RemoveSource(t, f, c.Cold, ".cold-disposed.json")
		}},
		{name: "cold_launch_recovery", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, string, error, func() (string, bool, error), func(context.Context) (string, string, error), func()) {
			f, c, _, _, _ := coldLaunchedFixture(t)
			sha, marker, err := ckp100Outcome(f.recoverCheckpointColdLaunchReceipt(ctx, c, noColdLaunchResources, noColdLaunchResources, hook))
			return sha, marker, err, func() (string, bool, error) {
					return ckp100Lookup(f.LookupCheckpointColdLaunchRecovery(context.Background(), c))
				}, func(ctx context.Context) (string, string, error) {
					return ckp100Outcome(f.recoverCheckpointColdLaunchReceipt(ctx, c, noColdLaunchResources, noColdLaunchResources, nil))
				}, ckp100RemoveSource(t, f, c.Cold, ".cold-launch-recovered.json")
		}},
		{name: "cold_contained_recovery", run: func(t *testing.T, ctx context.Context, hook func(string) error) (string, string, error, func() (string, bool, error), func(context.Context) (string, string, error), func()) {
			f, c, _, _, _ := coldContainedFixture(t)
			sha, marker, err := ckp100Outcome(f.recoverCheckpointColdContainedReceipt(ctx, c, noContainedResources, recordedContainedDrain, hook))
			return sha, marker, err, func() (string, bool, error) {
					return ckp100Lookup(f.LookupCheckpointColdContainedRecovery(context.Background(), c))
				}, func(ctx context.Context) (string, string, error) {
					return ckp100Outcome(f.recoverCheckpointColdContainedReceipt(ctx, c, noContainedResources, recordedContainedDrain, nil))
				}, ckp100RemoveSource(t, f, c.Cold, ".cold-contained-recovered.json")
		}},
	}
	for _, family := range families {
		for _, stage := range []string{"before_completion_time", "completion_stamped", "receipt_published"} {
			t.Run(family.name+"/"+stage, func(t *testing.T) {
				ctx, expire := context.WithCancelCause(context.Background())
				defer expire(nil)
				reached := false
				sha, marker, err, lookup, again, lose := family.run(t, ctx, func(s string) error {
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
				if stage == "before_completion_time" {
					// Lost before the receipt: no receipt, no reported success.
					if err == nil || found || lookupErr != nil {
						t.Fatal("deadline before completion committed", err, found, lookupErr)
					}
					return
				}
				// Deadline between the stamp and the receipt, or after it: the
				// durable receipt is the result, and it is fresh.
				if err != nil || sha == "" || marker != "" {
					t.Fatal("durable receipt reported failed or marked after deadline", err, marker)
				}
				if lookupErr != nil || !found || recorded != sha {
					t.Fatal("returned result differs from durable receipt", found, lookupErr)
				}
				// Replay after the deadline: an expired call is refused before
				// it reads anything, and the receipt is unchanged.
				if _, _, err = again(ctx); err == nil {
					t.Fatal("expired replay accepted")
				}
				// A live replay returns the same receipt, marked as a replay of
				// exactly that receipt.
				replayed, replayMarker, err := again(context.Background())
				if err != nil || replayed != sha || replayMarker != sha {
					t.Fatal("replay not marked", err, replayed == sha, replayMarker == sha)
				}
				if lose != nil {
					// Only the target receipt remains: republishing it is a
					// replay too, never a fresh stamp.
					lose()
					replayed, replayMarker, err = again(context.Background())
					if err != nil || replayed != sha || replayMarker != sha {
						t.Fatal("target receipt republished as fresh", err, replayed == sha, replayMarker == sha)
					}
				}
				final, found, err := lookup()
				if err != nil || !found || final != sha {
					t.Fatal("replay changed result", found, err)
				}
			})
		}
	}
}

// CKP-100: a cold launch that already completed is replayed, marked, from the
// helper's own receipt for the same command; the fresh launch itself needs a
// real VM and is bounded by receiptCompletionTime.
func TestColdRecoveryReplayIsMarked(t *testing.T) {
	ckp100CopyWithoutReflink(t)
	f, c, p := coldAllocatedFixture(t)
	result := ckp100CompletedColdWinner(t, p, c.Cold)
	out, e := f.ColdRecoverCheckpointReceipt(context.Background(), c.Cold)
	if e != nil || snapshotHash(out.Result) != snapshotHash(result) || !out.Replayed() || out.ExistingResultSHA256 != snapshotHash(result) {
		t.Fatal("replay with lost source publication not marked", e, out.ExistingResultSHA256)
	}
	looked, found, e := f.LookupCheckpointColdRecovery(context.Background(), c.Cold)
	if e != nil || !found || snapshotHash(looked) != snapshotHash(result) {
		t.Fatal("replay did not publish the source receipt", found, e)
	}
	if out, e = f.ColdRecoverCheckpointReceipt(context.Background(), c.Cold); e != nil || !out.Replayed() {
		t.Fatal("published replay not marked", e)
	}
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = f.ColdRecoverCheckpointReceipt(expired, c.Cold); e == nil {
		t.Fatal("expired replay accepted")
	}
	// The wrapper used by older callers returns the same receipt.
	if r, e := f.ColdRecoverCheckpoint(context.Background(), c.Cold); e != nil || snapshotHash(r) != snapshotHash(result) {
		t.Fatal("unmarked wrapper", e)
	}
	// The target manager's own completed.json replay is marked too. The
	// fleet reaches the manager only for a new target entry, so this branch
	// is exercised directly (review of #658: its mutant was otherwise dead).
	f.mu.Lock()
	entries, e := f.entries()
	var m *PersistentManager
	if e == nil {
		m, e = f.manager(entries[c.Cold.Identity.OperationID])
	}
	f.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	source := filepath.Join(f.dir, c.Cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID, "checkpoint-artifacts")
	if out, e = m.coldRecoverCheckpointReceipt(context.Background(), c.Cold, source, nil); e != nil || snapshotHash(out.Result) != snapshotHash(result) || !out.Replayed() || out.ExistingResultSHA256 != snapshotHash(result) {
		t.Fatal("manager replay of the target's completed receipt not marked", e, out.ExistingResultSHA256)
	}
}

func TestExecutedReceiptMarkerNamesItsReceipt(t *testing.T) {
	_, r := coldRecoveryFixture()
	if o := freshReceipt(r); o.Replayed() || o.ExistingResultSHA256 != "" {
		t.Fatal("fresh receipt marked")
	}
	o := replayedReceipt(r)
	if !o.Replayed() {
		t.Fatal("replay not marked")
	}
	o.Result.CompletedAt = o.Result.CompletedAt.Add(1)
	if o.Replayed() {
		t.Fatal("marker accepted for another receipt")
	}
}

// ckp100CompletedColdWinner writes a completed cold launch receipt in the
// allocated target, without its source publication.
func ckp100CompletedColdWinner(t *testing.T, p Profile, c CheckpointColdRecoveryCommand) CheckpointColdRecoveryResult {
	t.Helper()
	allocation, e := validateColdAllocation(p, c)
	if e != nil || len(allocation.Files) != 2 {
		t.Fatal(e)
	}
	prepared := checkpointColdPrepared{Version: 1, CommandSHA256: c.SHA256(), ProfileSHA256: profileHash(p)}
	for i, file := range allocation.Files {
		seal := retainedDiskSeal{Bytes: file.Artifact.Bytes, SHA256: file.Artifact.SHA256, Device: file.Object.Device, Inode: file.Object.Inode}
		if i == 0 {
			prepared.Disks.Root = seal
		} else {
			prepared.Disks.Data = seal
		}
	}
	_, result := coldRecoveryFixture()
	result.Command = c
	result.Status.OperationID = c.Identity.OperationID
	result.Status.CommandSHA256 = c.SHA256()
	result.Status.ProfileSHA256 = profileHash(p)
	result.Status.StartedAt = c.IssuedAt
	result.CompletedAt = c.IssuedAt
	result.CurrentCompatibility = c.Abort.Command.Resume.Manifest.Compatibility
	result.Runtime = checkpointRuntimeFixture(c.Identity.OperationID, c.SHA256(), result.CurrentCompatibility.HostBootID)
	if !result.ValidFor(c) {
		t.Fatal("completed winner fixture")
	}
	dir := filepath.Join(p.Workspace, "checkpoint-cold-recovery")
	for n, v := range map[string]any{"prepared.json": prepared, "launch.json": prepared, "completed.json": result} {
		if e = writeExclusive(dir, n, v); e != nil {
			t.Fatal(e)
		}
	}
	persistent, e := checkpointDirectory(p.Workspace, "persistent")
	if e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(persistent, c.Identity.OperationID+".started.json", result.Status); e != nil {
		t.Fatal(e)
	}
	return result
}
