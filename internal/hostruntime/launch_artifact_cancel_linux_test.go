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
			checks := 0
			ctx := cancelAfterArtifactCreate{base, path, func() {
				checks++
				if checks == 2 {
					cancel()
				}
			}}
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

// Use a private, root-only directory. A same-owner chown cannot tell us
// whether cancellation came before or after the ownership change.
func TestLaunchArtifactOwnershipBoundary(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("requires disposable Linux root")
	}
	const uid, gid = 61004, 61005
	for _, name := range []string{"before_root", "before_data", "after_executable", "after_disk"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(dir, "staged")
			base, cancel := context.WithCancel(t.Context())
			defer cancel()
			var before, after unix.Stat_t
			var err error
			var observed bool
			switch name {
			case "before_root", "before_data":
				src := filepath.Join(dir, "source")
				data := []byte("synthetic staged disk")
				if err := os.WriteFile(src, data, 0600); err != nil {
					t.Fatal(err)
				}
				verify := artifactRootVerify
				if name == "before_data" {
					verify = artifactDataVerify
				}
				var timer *launchStageTimer
				timer = (&LaunchStageMetrics{}).begin(false, func() time.Time {
					// The clock is read as verification ends and setup resumes.
					if timer != nil && timer.artifactPart == verify {
						if err := unix.Lstat(dest, &before); err != nil {
							t.Fatal(err)
						}
						observed = true
						cancel()
					}
					return time.Now()
				})
				timer.enter("runtime_artifacts")
				clone := func(out, _ int) error {
					n, e := unix.Pwrite(out, data, 0)
					if e != nil || n != len(data) {
						t.Fatal("fixture write", n, e)
					}
					return nil
				}
				err = reflinkPinnedTimed(base, Artifact{Path: src, SHA256: generationDigest(data)}, dest, uid, gid, clone, timer, verify)
				if !observed || before.Uid != 0 || before.Gid != 0 || before.Mode&0777 != 0600 {
					t.Fatal("missing verified disk before ownership change")
				}
			case "after_executable", "after_disk":
				out, e := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
				if e != nil {
					t.Fatal(e)
				}
				defer out.Close()
				mode := os.FileMode(0555)
				if name == "after_disk" {
					mode = 0600
				}
				ctx := cancelAfterArtifactCreate{base, dest, func() {
					if err := unix.Fstat(int(out.Fd()), &before); err != nil {
						t.Fatal(err)
					}
					if before.Uid == uid && before.Gid == gid {
						observed = true
						cancel()
					}
				}}
				err = setArtifactOwnerAndMode(ctx, out, uid, gid, mode)
				if !observed || before.Mode&0777 != 0400 {
					t.Fatal("missed cancellation after new owner and before chmod")
				}
			}
			if !errors.Is(err, context.Canceled) || unix.Lstat(dest, &after) != nil ||
				before.Dev != after.Dev || before.Ino != after.Ino || before.Mode != after.Mode || before.Uid != after.Uid || before.Gid != after.Gid {
				t.Fatal("metadata changed after cancellation", err)
			}
		})
	}
}

func TestLaunchArtifactTimerCancellation(t *testing.T) {
	for _, name := range []string{"clone", "sync", "verify", "metadata_sync"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "source"), filepath.Join(dir, "disk")
			data := []byte("synthetic staged disk")
			if err := os.WriteFile(src, data, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var timer *launchStageTimer
			var cloned bool
			var held *os.File
			timer = (&LaunchStageMetrics{}).begin(false, func() time.Time {
				if timer != nil {
					switch name {
					case "clone":
						if _, err := os.Lstat(dst); err == nil {
							cancel()
						}
					case "verify":
						if timer.artifactPart == artifactSync {
							if err := os.Rename(dst, dst+".held"); err != nil {
								t.Fatal(err)
							}
							cancel()
						}
					case "sync", "metadata_sync":
						if held != nil {
							if err := held.Close(); err != nil {
								t.Fatal(err)
							}
							cancel()
						}
					}
				}
				return time.Now()
			})
			timer.enter("runtime_artifacts")
			if name == "sync" || name == "metadata_sync" {
				previous := artifactClone
				if name == "metadata_sync" {
					previous = artifactSetup
				}
				timer.artifact(previous, itemRoot)
				var err error
				held, err = os.Create(dst)
				if err != nil {
					t.Fatal(err)
				}
				defer held.Close()
				// A sync attempted after the clock callback would return a closed-file error.
				if err = syncLaunchClone(ctx, timer, itemRoot, held); err != context.Canceled {
					t.Fatal("sync started despite cancellation", err)
				}
				return
			}
			clone := func(out, _ int) error {
				cloned = true
				_, err := unix.Pwrite(out, data, 0)
				return err
			}
			err := reflinkPinnedTimed(ctx, Artifact{Path: src, SHA256: generationDigest(data)}, dst, uint32(os.Geteuid()), uint32(os.Getegid()), clone, timer, artifactRootVerify)
			if err != context.Canceled || cloned != (name == "verify") {
				t.Fatal("unexpected work after expiry", cloned, err)
			}
			if _, err := os.Lstat(dst); !os.IsNotExist(err) {
				t.Fatal("unexpected destination", err)
			}
			if name == "verify" {
				got, err := os.ReadFile(dst + ".held")
				if err != nil || !bytes.Equal(got, data) {
					t.Fatal("lost staged data", err)
				}
			}
		})
	}
}

// Each clone syncs its own directory before the later workspace walk.
// A failure here leaves a verified disk for the independent prelaunch stop.
func TestLaunchArtifactCloneDirectorySync(t *testing.T) {
	for _, item := range []artifactItem{itemRoot, itemData} {
		for _, fault := range []string{"cancel", "eio"} {
			t.Run(artifactItemNames[item]+"/"+fault, func(t *testing.T) {
				p, _ := smokeSourcePair(t)
				src, verify := p.RootFS, artifactRootVerify
				if item == itemData {
					src, verify = p.DataDisk, artifactDataVerify
				}
				data, err := os.ReadFile(src.Path)
				if err != nil {
					t.Fatal(err)
				}
				work := filepath.Join(t.TempDir(), "work")
				jail := filepath.Join(work, "jail")
				if err := os.MkdirAll(jail, 0700); err != nil {
					t.Fatal(err)
				}
				dst := filepath.Join(jail, artifactItemNames[item]+".ext4")
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var attempts, completed, cleanup int
				setDurableHook(t, func(op durableOp) error {
					if op.Kind != "dirfsync" {
						t.Fatalf("unexpected operation %s", op.Kind)
					}
					switch op.Label {
					case "dir:jail":
						if !op.Done {
							attempts++
							if fault == "eio" {
								return unix.EIO
							}
						} else if op.Err == nil {
							completed++
							cancel()
						}
					case "dir:work":
						if op.Done && op.Err == nil {
							cleanup++
						}
					default:
						t.Fatalf("unexpected directory sync %s", op.Label)
					}
					return nil
				})
				launch := (&LaunchStageMetrics{}).begin(false, time.Now)
				launch.enter("runtime_artifacts")
				clone := func(out, _ int) error {
					_, err := unix.Pwrite(out, data, 0)
					return err
				}
				err = reflinkPinnedTimed(ctx, src, dst, uint32(os.Geteuid()), uint32(os.Getegid()), clone, launch, verify)
				launch.beforeCleanup()
				want, count := context.Canceled, 1
				if fault == "eio" {
					want, count = unix.EIO, 0
				}
				if !errors.Is(err, want) || attempts != 1 || completed != count || cleanup != 0 {
					t.Fatal("unexpected clone outcome", err, attempts, completed, cleanup)
				}
				if launch.artifactPart != artifactSync || launch.item != item {
					t.Fatal("wrong failure location", launch.artifactPart, launch.item)
				}
				before, err := os.Lstat(dst)
				if err != nil || !before.Mode().IsRegular() {
					t.Fatal("missing staged disk", err)
				}
				s := &persistentSession{
					p: p, work: work, jail: jail, pidfd: -1, jailfd: -1,
					cg: filepath.Join(work, "absent-cgroup"), ns: filepath.Join(work, "absent-netns"),
				}
				if err := s.Stop(); err != nil || !s.stopped || cleanup != 1 {
					t.Fatal("prelaunch cleanup did not settle", err, s.stopped, cleanup)
				}
				after, err := os.Lstat(dst)
				if err != nil || !os.SameFile(before, after) {
					t.Fatal("cleanup removed or replaced staged disk", err)
				}
				for _, path := range []string{src.Path, dst} {
					if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
						t.Fatal("disk contents changed", path, err)
					}
				}
			})
		}
	}
}

func TestLaunchWorkspaceCancellation(t *testing.T) {
	dir := t.TempDir()
	parent := filepath.Join(dir, "persistent-disks")
	s := &persistentSession{work: filepath.Join(parent, "work"), cg: filepath.Join(dir, "cg"), ns: filepath.Join(dir, "ns")}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.prepareLaunchWorkspace(ctx, false); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(parent); !os.IsNotExist(err) {
		t.Fatal("canceled launch allocated a parent", err)
	}

	base, stop := context.WithCancel(t.Context())
	defer stop()
	afterParent := cancelAfterArtifactCreate{base, parent, stop}
	if err := s.prepareLaunchWorkspace(afterParent, false); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(s.work); !os.IsNotExist(err) {
		t.Fatal("canceled launch allocated a workspace", err)
	}
	if err := s.prepareLaunchWorkspace(t.Context(), false); err != nil {
		t.Fatal("fresh launch could not reuse the parent", err)
	}
}
