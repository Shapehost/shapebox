package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

func TestLaunchArtifactCancelCopy(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "source"), filepath.Join(dir, "copy")
	data := []byte("pinned source")
	if err := os.WriteFile(src, data, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := copyPinned(ctx, Artifact{Path: src, SHA256: generationDigest(data)}, dst, 0600, uint32(os.Geteuid()), uint32(os.Getegid()))
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dst); !os.IsNotExist(err) {
		t.Fatal("canceled copy allocated a destination", err)
	}
}

func TestLaunchArtifactCancelClone(t *testing.T) {
	for _, step := range []artifactStep{artifactRootVerify, artifactDataVerify} {
		t.Run(artifactStepNames[step], func(t *testing.T) {
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "source"), filepath.Join(dir, "clone")
			data := []byte("pinned source")
			if err := os.WriteFile(src, data, 0600); err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				launch := (&LaunchStageMetrics{}).begin(false, time.Now)
				launch.enter("runtime_artifacts")
				// Model a successful, non-interruptible clone that outlives the budget.
				clone := func(out, _ int) error {
					if _, err := unix.Pwrite(out, data, 0); err != nil {
						return err
					}
					<-ctx.Done()
					return nil
				}
				err := reflinkPinnedTimed(ctx, Artifact{Path: src, SHA256: generationDigest(data)}, dst, uint32(os.Geteuid()), uint32(os.Getegid()), clone, launch, step)
				launch.beforeCleanup()
				want := itemRoot
				if step == artifactDataVerify {
					want = itemData
				}
				if launch.item != want || launch.longest != (artifactInterval{artifactClone, want, time.Second}) {
					t.Fatalf("wrong interrupted disk or longest interval: %v %+v", launch.item, launch.longest)
				}
				if !errors.Is(err, context.DeadlineExceeded) || launch.artifactPart != artifactClone || launch.artifactTime[artifactClone] != time.Second {
					t.Fatalf("clone deadline reported as %s after %s: %v", artifactStepNames[launch.artifactPart], launch.artifactTime[artifactClone], err)
				}
			})
			// The caller owns cleanup of the staged file on failure.
			for _, path := range []string{src, dst} {
				if got, err := os.ReadFile(path); err != nil || string(got) != string(data) {
					t.Fatal("unexpected file after interrupted staging", path, err)
				}
			}
		})
	}
}

// Observe context checks after exclusive creation until cancellation.
// No timing assumptions or production hooks are needed.
type cancelAfterArtifactCreate struct {
	context.Context
	path     string
	onCreate func()
}

func (c cancelAfterArtifactCreate) Err() error {
	if c.Context.Err() == nil {
		if _, err := os.Lstat(c.path); err == nil {
			c.onCreate()
		}
	}
	return c.Context.Err()
}

func TestLaunchArtifactCancelAfterChown(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{{"executable", 0555}, {"disk", 0600}} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "staged")
			out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			base, cancel := context.WithCancel(t.Context())
			defer cancel()
			// Cancel on the first budget check after the ownership change.
			ctx := cancelAfterArtifactCreate{base, path, cancel}
			err = setArtifactOwnerAndMode(ctx, out, uint32(os.Geteuid()), uint32(os.Getegid()), tc.mode)
			if !errors.Is(err, context.Canceled) {
				t.Fatal("missed cancellation after chown", err)
			}
			info, err := out.Stat()
			if err != nil || info.Mode().Perm() != 0400 {
				t.Fatal("changed mode after cancellation", info, err)
			}
		})
	}
}

func TestLaunchArtifactCancelPartialCopy(t *testing.T) {
	const chunk = 1 << 20 // copyPinned's buffer size
	data := append(bytes.Repeat([]byte{0x5a}, chunk), 0x7f)
	for _, file := range []struct {
		name string
		mode os.FileMode
	}{
		{"firecracker", 0555}, {"jailer", 0555}, {"vmlinux", 0600}, {"initrd", 0600},
	} {
		for i, point := range []string{"before_read", "before_write"} {
			t.Run(file.name+"/"+point, func(t *testing.T) {
				dir := t.TempDir()
				src, dst := filepath.Join(dir, "source"), filepath.Join(dir, file.name)
				if err := os.WriteFile(src, data, 0600); err != nil {
					t.Fatal(err)
				}
				base, cancel := context.WithCancel(t.Context())
				defer cancel()
				var partial os.FileInfo
				checks := 0
				ctx := cancelAfterArtifactCreate{base, dst, func() {
					info, err := os.Lstat(dst)
					if err != nil {
						t.Fatal(err)
					}
					// After the first write, copyPinned checks the context
					// before reading the tail and again before writing it.
					if info.Size() == chunk {
						checks++
						if checks == i+1 {
							partial = info
							cancel()
						}
					}
				}}
				a := Artifact{Path: src, SHA256: generationDigest(data)}
				err := copyPinned(ctx, a, dst, file.mode, uint32(os.Geteuid()), uint32(os.Getegid()))
				if err != context.Canceled || partial == nil {
					t.Fatal("missed cancellation during copy", err)
				}
				after, err := os.Lstat(dst)
				if err != nil || !os.SameFile(partial, after) || after.Mode().Perm() != 0600 {
					t.Fatal("partial copy removed, replaced or finalized", err)
				}
				if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, data[:chunk]) {
					t.Fatal("unexpected partial copy", len(got), err)
				}
				if got, err := os.ReadFile(src); err != nil || !bytes.Equal(got, data) {
					t.Fatal("source changed", err)
				}
			})
		}
	}
}

func TestLaunchArtifactCancelAfterCreate(t *testing.T) {
	for _, stage := range []string{"root.ext4", "data.ext4", "vmlinux"} {
		for _, change := range []string{"unchanged", "replacement", "nonempty", "hardlink", "symlink", "missing"} {
			t.Run(stage+"/"+change, func(t *testing.T) {
				dir := t.TempDir()
				src, dst := filepath.Join(dir, "source"), filepath.Join(dir, stage)
				data := []byte("pinned source")
				if err := os.WriteFile(src, data, 0600); err != nil {
					t.Fatal(err)
				}
				a := Artifact{Path: src, SHA256: generationDigest(data)}
				base, cancel := context.WithCancel(t.Context())
				defer cancel()
				var before os.FileInfo
				ctx := cancelAfterArtifactCreate{base, dst, func() {
					var err error
					switch change {
					case "symlink":
						if err = os.Rename(dst, dst+".original"); err == nil {
							err = os.Symlink(dst+".original", dst)
						}
					case "replacement":
						if err = os.Rename(dst, dst+".original"); err == nil {
							err = os.WriteFile(dst, nil, 0600)
						}
					case "nonempty":
						err = os.WriteFile(dst, []byte("preserve"), 0600)
					case "hardlink":
						err = os.Link(dst, dst+".link")
					}
					if err != nil {
						t.Fatal(err)
					}
					before, err = os.Lstat(dst)
					if err != nil {
						t.Fatal(err)
					}
					if change == "missing" {
						if err := os.Remove(dst); err != nil {
							t.Fatal(err)
						}
					}
					cancel()
				}}
				uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
				var err error
				if stage == "vmlinux" {
					err = copyPinned(ctx, a, dst, 0600, uid, gid)
				} else {
					err = reflinkPinned(ctx, a, dst, uid, gid, func(int, int) error { t.Fatal("clone invoked after cancellation"); return nil })
				}
				if before == nil || !errors.Is(err, context.Canceled) {
					t.Fatal("missed cancellation after exclusive create", err)
				}
				after, statErr := os.Lstat(dst)
				if change == "missing" {
					if !errors.Is(err, ErrRecoveryRequired) || !errors.Is(err, unix.ENOENT) || !os.IsNotExist(statErr) {
						t.Fatal("missing destination error lost", err, statErr)
					}
				} else if change == "unchanged" {
					if !os.IsNotExist(statErr) || err != context.Canceled {
						t.Fatal("canceled placeholder cleanup failed", err, statErr)
					}
					if err := syncPersistentDisk(dst, true); err != nil {
						t.Fatal("prelaunch cleanup", err)
					}
				} else if !errors.Is(err, ErrRecoveryRequired) || statErr != nil || !os.SameFile(before, after) || before.Size() != after.Size() {
					t.Fatal("changed destination must be retained for recovery", err, statErr)
				}
			})
		}
	}
}
