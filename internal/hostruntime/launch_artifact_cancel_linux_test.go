package hostruntime

import (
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

// Deliver cancellation at the first context check after exclusive creation.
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
