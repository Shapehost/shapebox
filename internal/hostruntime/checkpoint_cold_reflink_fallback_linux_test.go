//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// checkpointColdProductClone is the product value of checkpointColdDiskClone
// (unix.IoctlFileClone), saved by package initialization before TestMain
// installs the fixture fallback.
var checkpointColdProductClone = checkpointColdDiskClone

// checkpointColdCopyFallbacks counts the clones that the fixture fallback
// served by a byte copy because the filesystem refused FICLONE.
var checkpointColdCopyFallbacks atomic.Int64

// installCheckpointColdFixtureFallback lets the cold fixtures prepare their
// target disks where the test workspace has no reflink (ext4 under Docker's
// overlayfs, tmpfs). TestMain installs it once, before any test runs, so no
// test observes the substitution changing. Where FICLONE works the fixtures
// still reflink. The product seam stays unix.IoctlFileClone and refuses
// without reflink (TestCheckpointColdDiskCloneSeamIsReflinkInProduct,
// TestCheckpointColdProductCloneRequiresReflink).
func installCheckpointColdFixtureFallback() {
	checkpointColdDiskClone = checkpointColdCloneOrCopy(checkpointColdProductClone)
	// The snapshot restore's clone (SEC-90 slice 5f fixtures) falls back the
	// same way.
	snapshotRestoreDiskClone = checkpointColdCloneOrCopy(snapshotRestoreProductClone)
}

// snapshotRestoreProductClone is the product value of
// snapshotRestoreDiskClone, captured before TestMain installs the fallback.
var snapshotRestoreProductClone = snapshotRestoreDiskClone

// reflinkUnsupported reports whether a FICLONE error means that the
// filesystem (or the pair of filesystems) cannot reflink at all, rather than
// that this clone failed.
func reflinkUnsupported(e error) bool {
	return errors.Is(e, unix.EOPNOTSUPP) || errors.Is(e, unix.EXDEV) || errors.Is(e, unix.ENOTTY)
}

// checkpointColdCloneOrCopy returns clone, falling back to a byte copy only
// when clone reports that reflink is unsupported. Any other error, and
// success, are returned unchanged.
func checkpointColdCloneOrCopy(clone func(dst, src int) error) func(dst, src int) error {
	return func(dst, src int) error {
		e := clone(dst, src)
		if !reflinkUnsupported(e) {
			return e
		}
		checkpointColdCopyFallbacks.Add(1)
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
}

// TestCheckpointColdFixtureFallbackBranches pins both branches of the fixture
// fallback with a scripted clone: a successful or otherwise failed clone is
// never followed by a copy (a fallback that always copies would hide a
// reflink regression), and only an unsupported-reflink errno is.
func TestCheckpointColdFixtureFallbackBranches(t *testing.T) {
	source := bytes.Repeat([]byte("0123456789abcdef"), (5<<20)/32+7) // > 2 copy buffers, not aligned
	cloned := []byte("written by the scripted reflink")
	for _, tc := range []struct {
		name   string
		result error
		copied bool
	}{
		{"reflinked", nil, false},
		{"EOPNOTSUPP", unix.EOPNOTSUPP, true},
		{"EXDEV", unix.EXDEV, true},
		{"ENOTTY", unix.ENOTTY, true},
		{"wrapped EXDEV", fmt.Errorf("clone: %w", unix.EXDEV), true},
		{"EIO", unix.EIO, false},
		{"EINVAL", unix.EINVAL, false},
		{"EPERM", unix.EPERM, false},
		{"EBADF", unix.EBADF, false},
		{"ENOSPC", unix.ENOSPC, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			srcPath, dstPath := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
			if e := os.WriteFile(srcPath, source, 0600); e != nil {
				t.Fatal(e)
			}
			src, e := os.Open(srcPath)
			if e != nil {
				t.Fatal(e)
			}
			defer src.Close()
			dst, e := os.OpenFile(dstPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				t.Fatal(e)
			}
			defer dst.Close()
			calls := 0
			clone := func(d, s int) error {
				calls++
				if d != int(dst.Fd()) || s != int(src.Fd()) {
					t.Errorf("clone got fds %d, %d", d, s)
				}
				if tc.result == nil {
					if _, e := unix.Pwrite(d, cloned, 0); e != nil {
						return e
					}
				}
				return tc.result
			}
			before := checkpointColdCopyFallbacks.Load()
			e = checkpointColdCloneOrCopy(clone)(int(dst.Fd()), int(src.Fd()))
			fallbacks := checkpointColdCopyFallbacks.Load() - before
			got, re := os.ReadFile(dstPath)
			if re != nil {
				t.Fatal(re)
			}
			if calls != 1 {
				t.Fatalf("clone called %d times, want once", calls)
			}
			switch {
			case tc.copied:
				if e != nil || !bytes.Equal(got, source) || fallbacks != 1 {
					t.Fatalf("unsupported reflink: err %v, %d of %d bytes equal, %d fallbacks; want a full byte copy", e, len(got), len(source), fallbacks)
				}
			case tc.result == nil:
				if e != nil || !bytes.Equal(got, cloned) || fallbacks != 0 {
					t.Fatalf("successful reflink: err %v, target %q, %d fallbacks; want the clone's bytes and no copy", e, got, fallbacks)
				}
			default:
				if !errors.Is(e, tc.result) || len(got) != 0 || fallbacks != 0 {
					t.Fatalf("clone failure %v: err %v, %d target bytes, %d fallbacks; want the error and no copy", tc.result, e, len(got), fallbacks)
				}
			}
		})
	}
}

// TestCheckpointColdProductCloneRequiresReflink keeps the product's
// reflink-or-refuse rule observable on a real filesystem: with the product
// seam, cold disk preparation fails where FICLONE is unsupported (it never
// byte-copies), and reflinks where it is supported. It also checks that the
// installed fixture fallback copies only on a filesystem without reflink.
// Exactly one of the two filesystem subtests runs; the other skips and names
// the probe result.
func TestCheckpointColdProductCloneRequiresReflink(t *testing.T) {
	if reflect.ValueOf(checkpointColdProductClone).Pointer() != reflect.ValueOf(unix.IoctlFileClone).Pointer() {
		t.Fatal("saved product seam is not unix.IoctlFileClone")
	}
	fixture := func(t *testing.T) (Profile, CheckpointColdRecoveryCommand, string, error) {
		p, m, source := checkpointCleanupFileFixture(t)
		p.UID = 61011
		p.GID = 61012
		c, _ := coldRecoveryFixture()
		c.Abort.Command.Resume.Manifest = m
		if e := os.Mkdir(filepath.Join(p.Workspace, "checkpoint-cold-recovery"), 0700); e != nil {
			t.Fatal(e)
		}
		return p, c, filepath.Dir(source), probeReflink(t, filepath.Join(source, checkpoint.RootFileName), p.Workspace)
	}
	run := func(t *testing.T, clone func(dst, src int) error) (int64, error) {
		p, c, sourceRoot, _ := fixture(t)
		saved := checkpointColdDiskClone
		checkpointColdDiskClone = clone
		defer func() { checkpointColdDiskClone = saved }()
		before := checkpointColdCopyFallbacks.Load()
		seals, e := prepareCheckpointColdDisks(context.Background(), p, c, sourceRoot)
		if e == nil {
			e = verifyCheckpointColdDisks(context.Background(), p, c, seals)
		}
		return checkpointColdCopyFallbacks.Load() - before, e
	}
	_, _, _, probe := fixture(t)
	if probe != nil && !reflinkUnsupported(probe) {
		t.Fatalf("FICLONE probe failed with %v, which is neither success nor unsupported reflink", probe)
	}
	t.Run("without reflink", func(t *testing.T) {
		if probe == nil {
			t.Skip("the test workspace supports FICLONE (reflink probe succeeded); the refusal branch needs a filesystem without reflink, such as ext4 or tmpfs")
		}
		if _, e := run(t, checkpointColdProductClone); !reflinkUnsupported(e) {
			t.Fatalf("product seam on a filesystem without reflink (probe: %v): got %v, want an unsupported-reflink refusal", probe, e)
		}
		if n, e := run(t, checkpointColdDiskClone); e != nil || n != 2 {
			t.Fatalf("fixture fallback without reflink: err %v, %d copies; want both disks copied", e, n)
		}
	})
	t.Run("with reflink", func(t *testing.T) {
		if probe != nil {
			t.Skipf("the test workspace has no reflink (FICLONE probe: %v); run on XFS with reflink or btrfs to exercise the reflink branch", probe)
		}
		if _, e := run(t, checkpointColdProductClone); e != nil {
			t.Fatalf("product seam on a reflink filesystem: %v", e)
		}
		if n, e := run(t, checkpointColdDiskClone); e != nil || n != 0 {
			t.Fatalf("fixture fallback with reflink: err %v, %d copies; want reflinks only", e, n)
		}
	})
}

// probeReflink reports what FICLONE returns for a clone of src into a new
// file in dir: the same source and target filesystems as the cold fixture.
func probeReflink(t *testing.T, src, dir string) error {
	t.Helper()
	in, e := os.Open(src)
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	out, e := os.CreateTemp(dir, ".reflink-probe-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(out.Name())
	defer out.Close()
	return unix.IoctlFileClone(int(out.Fd()), int(in.Fd()))
}
