//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func importTestAbort(s PublicationRestoreSpec) PublicationImportAbort {
	return PublicationImportAbort{Spec: s, AbortOperationID: strings.Repeat("7", 32), RequestedAt: time.Now().UTC().Add(-time.Second)}
}
func importDiskPath(p Profile, s PublicationRestoreSpec, name string) string {
	return filepath.Join(p.Workspace, "persistent-disks", s.Restore.OperationID, "jails", "firecracker", s.Restore.OperationID, "root", name)
}
func TestPublicationImportAbortPartialPairReplayFencingAndAccounting(t *testing.T) {
	f, m, s, a, _ := importTestPair(t)
	ctx := context.Background()
	abort := importTestAbort(s)
	if e := f.WritePublicationRestoreChunk(ctx, s, "root", 0, a); e != nil {
		t.Fatal(e)
	}
	receipt, e := f.AbortPublicationRestore(ctx, abort)
	if e != nil || !receipt.ValidFor(abort) {
		t.Fatal(receipt, e)
	}
	if e = publicationImportPairAbsent(m.p, s); e != nil {
		t.Fatal(e)
	}
	if e = f.WritePublicationRestoreChunk(ctx, s, "root", 0, a); e == nil {
		t.Fatal("late write")
	}
	if _, e = f.SealPublicationRestore(ctx, s); e == nil {
		t.Fatal("late seal")
	}
	if _, e = f.StartPublicationRestore(ctx, s); e == nil {
		t.Fatal("late start")
	}
	restarted := &PersistentFleet{p: f.p, dir: f.dir, limits: f.limits}
	got, found, e := restarted.LookupPublicationRestoreAbort(ctx, abort)
	if e != nil || !found || got.RemovedAt != receipt.RemovedAt {
		t.Fatal(got, found, e)
	}
	replay, e := restarted.AbortPublicationRestore(ctx, abort)
	if e != nil || replay.RemovedAt != receipt.RemovedAt {
		t.Fatal(replay, e)
	}
	entries, e := f.entries()
	if e != nil {
		t.Fatal(e)
	}
	active, retained, usage, e := restarted.resourceUsage(entries)
	if e != nil || active != 0 || retained != 0 || usage.DiskMiB != 0 {
		t.Fatal(active, retained, usage, e)
	}
	if _, e = os.Stat(filepath.Join(m.p.Workspace, "persistent-deletions")); !os.IsNotExist(e) {
		t.Fatal("fabricated runtime deletion", e)
	}
	changed := abort
	changed.AbortOperationID = strings.Repeat("8", 32)
	if _, e = f.AbortPublicationRestore(ctx, changed); !errors.Is(e, ErrProfileConflict) {
		t.Fatal("abort identity changed", e)
	}
}
func TestPublicationImportAbortBeforeBeginTombstone(t *testing.T) {
	work := snapshotProtectedTemp(t)
	dir := filepath.Join(work, "fleet")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	s := publicationTestSpec()
	f := &PersistentFleet{p: Profile{Workspace: work}, dir: dir}
	abort := importTestAbort(s)
	r, e := f.AbortPublicationRestore(context.Background(), abort)
	if e != nil || !r.ValidFor(abort) {
		t.Fatal(r, e)
	}
	if e = f.publicationImportFence(s); e == nil {
		t.Fatal("late begin not fenced")
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 0 {
		t.Fatal("abort created import owner", entries, e)
	}
}
func TestPublicationImportAbortUnsafeOrStartedStaysHeld(t *testing.T) {
	for _, kind := range []string{"missing-seal", "replacement", "symlink", "hardlink", "extra", "runtime-intent"} {
		t.Run(kind, func(t *testing.T) {
			f, m, s, _, _ := importTestPair(t)
			path := importDiskPath(m.p, s, "root.ext4")
			switch kind {
			case "missing-seal":
				if e := os.Remove(filepath.Join(m.p.Workspace, "publication-import-disks.json")); e != nil {
					t.Fatal(e)
				}
			case "replacement":
				if e := os.Rename(path, path+".retained"); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(path, make([]byte, 4096), 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Chown(path, int(m.p.UID), int(m.p.GID)); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e := os.Rename(path, path+".retained"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(path+".retained", path); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(path, filepath.Join(m.p.Workspace, "external-link")); e != nil {
					t.Fatal(e)
				}
			case "extra":
				if e := os.WriteFile(importDiskPath(m.p, s, "unknown"), []byte("retain"), 0600); e != nil {
					t.Fatal(e)
				}
			case "runtime-intent":
				if e := os.Mkdir(filepath.Join(m.p.Workspace, "persistent"), 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(filepath.Join(m.p.Workspace, "persistent", s.Restore.OperationID+".intent.json"), []byte("{}"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			abort := importTestAbort(s)
			if _, e := f.AbortPublicationRestore(context.Background(), abort); e == nil {
				t.Fatal("unsafe abort accepted")
			}
			if _, found, e := f.LookupPublicationRestoreAbort(context.Background(), abort); e != nil || found {
				t.Fatal("false completion", found, e)
			}
			if _, e := os.Lstat(path); e != nil {
				t.Fatal("unsafe path removed", e)
			}
			if _, e := os.Stat(importDiskPath(m.p, s, "data.ext4")); e != nil {
				t.Fatal("peer disk removed before pair checks", e)
			}
		})
	}
}
func TestPublicationImportAbortJoinsOnlyMatchingSeal(t *testing.T) {
	f, m, s, _, _ := importTestPair(t)
	abort := importTestAbort(s)
	done := make(chan struct{})
	canceled := make(chan struct{})
	f.publicationImportLease = done
	f.publicationImportOwner = s.Restore.OperationID
	f.publicationImportCommand = s.Restore.CommandSHA256
	f.publicationImportCancel = func() { close(canceled) }
	result := make(chan error, 1)
	go func() { _, e := f.AbortPublicationRestore(context.Background(), abort); result <- e }()
	<-canceled
	select {
	case e := <-result:
		t.Fatal("abort completed before drain", e)
	default:
	}
	if _, e := os.Stat(importDiskPath(m.p, s, "root.ext4")); e != nil {
		t.Fatal("removed before drain", e)
	}
	f.mu.Lock()
	f.publicationImportLease = nil
	f.publicationImportCancel = nil
	close(done)
	f.mu.Unlock()
	select {
	case e := <-result:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("abort did not finish")
	}
	other, _, spec, _, _ := importTestPair(t)
	lease := make(chan struct{})
	other.publicationImportLease = lease
	other.publicationImportOwner = "other"
	other.publicationImportCancel = func() { t.Error("canceled another import") }
	if _, e := other.AbortPublicationRestore(context.Background(), importTestAbort(spec)); e != nil {
		t.Fatal(e)
	}
	if other.publicationImportLease != lease {
		t.Fatal("changed unrelated lease")
	}
	select {
	case <-lease:
		t.Fatal("closed unrelated lease")
	default:
	}
}
func TestPublicationImportAbortCanceledContextDoesNotMutate(t *testing.T) {
	f, _, s, _, _ := importTestPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := f.AbortPublicationRestore(ctx, importTestAbort(s)); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(f.p.Workspace, "publication-import-aborts")); !os.IsNotExist(e) {
		t.Fatal("canceled request mutated", e)
	}
}

func TestPublicationImportAbortPartialUnlinkRecoveryAndEmptyUnsealedAllocation(t *testing.T) {
	for _, kind := range []string{"partial-unlink", "empty-unsealed"} {
		t.Run(kind, func(t *testing.T) {
			f, m, s, _, _ := importTestPair(t)
			abort := importTestAbort(s)
			if e := os.Remove(importDiskPath(m.p, s, "root.ext4")); e != nil {
				t.Fatal(e)
			}
			if kind == "empty-unsealed" {
				if e := os.Remove(importDiskPath(m.p, s, "data.ext4")); e != nil {
					t.Fatal(e)
				}
				if e := os.Remove(filepath.Join(m.p.Workspace, "publication-import-disks.json")); e != nil {
					t.Fatal(e)
				}
			}
			dir := filepath.Join(f.p.Workspace, "publication-import-aborts")
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			if e := snapshotWrite(dir, s.Restore.OperationID+".closing.json", abort); e != nil {
				t.Fatal(e)
			}
			r, e := f.AbortPublicationRestore(context.Background(), abort)
			if e != nil || !r.ValidFor(abort) {
				t.Fatal(r, e)
			}
			if e = publicationImportPairAbsent(m.p, s); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestPublicationImportAbortReceiptWithoutClosingFailsClosed(t *testing.T) {
	f, _, s, _, _ := importTestPair(t)
	a := importTestAbort(s)
	dir := filepath.Join(f.p.Workspace, "publication-import-aborts")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	r := PublicationImportAbortReceipt{Version: 1, Abort: a, RemovedAt: time.Now().UTC()}
	if e := snapshotWrite(dir, s.Restore.OperationID+".receipt.json", r); e != nil {
		t.Fatal(e)
	}
	if _, _, e := f.LookupPublicationRestoreAbort(context.Background(), a); e == nil {
		t.Fatal("orphan receipt accepted")
	}
	if _, e := f.AbortPublicationRestore(context.Background(), a); e == nil {
		t.Fatal("orphan receipt authorized cleanup")
	}
}
