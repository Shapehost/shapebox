//go:build linux

package checkpoint

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// ownerWorkspace returns a fresh owner workspace, its checkpoint store root and
// an open (unlocked) handle on the workspace directory.
func ownerWorkspace(t *testing.T) (string, string, *os.File) {
	t.Helper()
	_, fixtureRoot, _, _ := storeFixture(t)
	workspace := filepath.Join(fixtureRoot, "owner")
	root := filepath.Join(workspace, "checkpoint-artifacts")
	if e := os.MkdirAll(root, 0700); e != nil {
		t.Fatal(e)
	}
	return workspace, root, openLockHandle(t, workspace)
}

func openLockHandle(t *testing.T, dir string) *os.File {
	t.Helper()
	fd, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	f := os.NewFile(uintptr(fd), dir)
	t.Cleanup(func() { f.Close() })
	return f
}

func flock(t *testing.T, f *os.File, how int) {
	t.Helper()
	if e := unix.Flock(int(f.Fd()), how|unix.LOCK_NB); e != nil {
		t.Fatal(e)
	}
}

func provenOwner(t *testing.T, f *os.File) OwnerLock {
	t.Helper()
	l, e := ProveOwnerLock(f)
	if e != nil {
		t.Fatal(e)
	}
	return l
}

func TestProveOwnerLockRequiresHeldExclusiveFlock(t *testing.T) {
	workspace, root, f := ownerWorkspace(t)
	if _, e := ProveOwnerLock(nil); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("nil handle proved", e)
	}
	if _, e := ProveOwnerLock(f); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("unlocked handle proved", e)
	}
	flock(t, f, unix.LOCK_SH)
	if _, e := ProveOwnerLock(f); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("shared lock proved", e)
	}
	flock(t, f, unix.LOCK_UN)
	// Another open file description holding the lock is not this handle's lock.
	holder := openLockHandle(t, workspace)
	flock(t, holder, unix.LOCK_EX)
	if _, e := ProveOwnerLock(f); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("lock held by another description proved", e)
	}
	flock(t, holder, unix.LOCK_UN)
	file, e := os.OpenFile(filepath.Join(workspace, "plain"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer file.Close()
	flock(t, file, unix.LOCK_EX)
	if _, e := ProveOwnerLock(file); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("non-directory lock proved", e)
	}
	flock(t, f, unix.LOCK_EX)
	s, e := Open(root, provenOwner(t, f))
	if e != nil {
		t.Fatal(e)
	}
	s.Close()
	closed := openLockHandle(t, workspace)
	closed.Close()
	if _, e := ProveOwnerLock(closed); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("closed handle proved", e)
	}
}

func TestOpenBindsOwnerLockToStoreParent(t *testing.T) {
	workspace, root, f := ownerWorkspace(t)
	if _, e := Open(root, OwnerLock{}); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("zero token opened a store", e)
	}
	if _, e := Open(root, OwnerLock{unchecked: true, file: f}); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("unproven token with a handle opened a store", e)
	}
	// A held lock on a sibling, the store root itself, or an ancestor above the
	// workspace is not the owner lock of this store.
	sibling := filepath.Join(filepath.Dir(workspace), "other")
	if e := os.Mkdir(sibling, 0700); e != nil {
		t.Fatal(e)
	}
	for _, dir := range []string{sibling, root, filepath.Dir(workspace)} {
		h := openLockHandle(t, dir)
		flock(t, h, unix.LOCK_EX)
		if _, e := Open(root, provenOwner(t, h)); !errors.Is(e, ErrOwnerLock) {
			t.Fatalf("lock on %s opened %s: %v", dir, root, e)
		}
		flock(t, h, unix.LOCK_UN)
	}
	if _, e := OpenReader(root); e != nil {
		t.Fatal("reader needs no owner lock", e)
	}
}

func TestStoreMutationReprovesOwnerLock(t *testing.T) {
	workspace, root, f := ownerWorkspace(t)
	_, _, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	flock(t, f, unix.LOCK_EX)
	s, e := Open(root, provenOwner(t, f))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	// The lock released after Open: no mutation, nothing written.
	flock(t, f, unix.LOCK_UN)
	if _, e = s.Publish(ctx, m, src); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("publish without the owner lock", e)
	}
	if names, _ := os.ReadDir(root); len(names) != 0 {
		t.Fatalf("unowned publish wrote %d names", len(names))
	}
	// Another description taking the lock does not lend it to this store.
	other := openLockHandle(t, workspace)
	flock(t, other, unix.LOCK_EX)
	if _, e = s.Publish(ctx, m, src); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("publish under another holder's lock", e)
	}
	flock(t, other, unix.LOCK_UN)
	flock(t, f, unix.LOCK_EX)
	if _, e = s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	h := fixtureExportHold(m)
	if err := s.BeginExportHold(ctx, h); err != nil {
		t.Fatal(err)
	}
	flock(t, f, unix.LOCK_UN)
	if err := s.ReleaseExportHold(ctx, h); !errors.Is(err, ErrOwnerLock) {
		t.Fatal("release without lock", err)
	}
	if _, err := s.Verify(ctx, m.CheckpointID, pin); !errors.Is(err, ErrBusy) {
		t.Fatal("lost hold", err)
	}
	flock(t, f, unix.LOCK_EX)
	if err := s.ReleaseExportHold(ctx, h); err != nil {
		t.Fatal(err)
	}
	flock(t, f, unix.LOCK_UN)
	if _, err := s.Relinquish(ctx, relinquishRequest(m)); !errors.Is(err, ErrOwnerLock) {
		t.Fatal("relinquish without lock", err)
	}
	if err := s.BeginExportHold(ctx, h); !errors.Is(err, ErrOwnerLock) {
		t.Fatal("begin without lock", err)
	}
	before, e := s.Ownership(ctx, m.CheckpointID, pin)
	if e != nil {
		t.Fatal("reads need no owner lock", e)
	}
	if _, _, e = s.ClaimResume(ctx, m.CheckpointID, pin, resumeIdentity(m), m.Compatibility); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("claim without the owner lock", e)
	}
	if _, e = s.Retire(ctx, m.CheckpointID, pin); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("retire without the owner lock", e)
	}
	if _, e = s.Collect(ctx, m.CheckpointID, pin); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("collect without the owner lock", e)
	}
	if after, e := s.Ownership(ctx, m.CheckpointID, pin); e != nil || !reflect.DeepEqual(after, before) {
		t.Fatal("refused mutations changed ownership", e)
	}
	// Closing the lock handle (the manager released its owner lock) leaves
	// the store unable to write even if the workspace is locked again.
	f.Close()
	again := openLockHandle(t, workspace)
	flock(t, again, unix.LOCK_EX)
	if _, _, e = s.ClaimResume(ctx, m.CheckpointID, pin, resumeIdentity(m), m.Compatibility); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("claim through a closed owner lock", e)
	}
	t2, e := Open(root, provenOwner(t, again))
	if e != nil {
		t.Fatal(e)
	}
	defer t2.Close()
	if _, _, e = t2.ClaimResume(ctx, m.CheckpointID, pin, resumeIdentity(m), m.Compatibility); e != nil {
		t.Fatal("claim under the re-acquired owner lock", e)
	}
}

func TestPreparedRetirementCommitReprovesOwnerLock(t *testing.T) {
	_, root, f := ownerWorkspace(t)
	_, _, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	flock(t, f, unix.LOCK_EX)
	s, e := Open(root, provenOwner(t, f))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if _, e = s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e = s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	first := resumeIdentity(m)
	owner, _, e := s.ClaimResume(ctx, m.CheckpointID, pin, first, m.Compatibility)
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.PrepareUnlaunchedRetirement(ctx, m, owner)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	flock(t, f, unix.LOCK_UN)
	receipt := UnlaunchedResumeRetirement{Version: 1, Resume: first, ManifestSHA256: pin, ReceiptSHA256: strings.Repeat("3", 64), QuarantineSHA256: strings.Repeat("4", 64), RetiredAt: m.CreatedAt.Add(2 * time.Second)}
	if _, e = p.Commit(ctx, receipt); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("prepared commit after the owner lock was released", e)
	}
	if after, e := s.Ownership(ctx, m.CheckpointID, pin); e != nil || after.Phase != "resume_claimed" {
		t.Fatal("refused commit changed ownership", after.Phase, e)
	}
}

func TestOwnerLockTestModeDoesNotHonourOtherTokens(t *testing.T) {
	_, root, _ := ownerWorkspace(t)
	if _, e := Open(root, OwnerLock{}); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("zero token honoured in test mode", e)
	}
	ownerLockTestMode = false
	defer func() { ownerLockTestMode = true }()
	if _, e := Open(root, testOwner()); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("unchecked token honoured outside test mode", e)
	}
}

// A store whose owner lock is gone must not change the store directory at all,
// not even by sweeping a dead writer's orphan temporary. A Reader still sweeps:
// the sweep is debris repair under the store lock, not a record change.
func TestUnownedMutationDoesNotSweepOrphans(t *testing.T) {
	_, root, f := ownerWorkspace(t)
	_, _, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	flock(t, f, unix.LOCK_EX)
	s, e := Open(root, provenOwner(t, f))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if _, e = s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	orphan := filepath.Join(root, ".checkpoint-owner-"+strings.Repeat("d", 32))
	if e = os.WriteFile(orphan, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	flock(t, f, unix.LOCK_UN)
	if _, e = s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); !errors.Is(e, ErrOwnerLock) {
		t.Fatal("record without the owner lock", e)
	}
	if _, e = os.Lstat(orphan); e != nil {
		t.Fatal("unowned mutation swept the store directory", e)
	}
	r, e := OpenReader(root)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	if _, e = r.Verify(ctx, m.CheckpointID, pin); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(orphan); !os.IsNotExist(e) {
		t.Fatal("reader left the orphan temporary", e)
	}
}
