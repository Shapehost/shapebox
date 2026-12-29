//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckpointColdClonesOnlyAuthenticatedDisks(t *testing.T) {
	p, m, source := checkpointCleanupFileFixture(t)
	p.UID = 61011
	p.GID = 61012
	c, _ := coldRecoveryFixture()
	c.Abort.Command.Resume.Manifest = m
	if e := os.Mkdir(filepath.Join(p.Workspace, "checkpoint-cold-recovery"), 0700); e != nil {
		t.Fatal(e)
	}
	sourceRoot := filepath.Dir(source)
	// This low-level test intentionally makes RAM/state unavailable. The caller's
	// full Store.Verify is separate; materialization itself must consume disks only.
	for _, n := range []string{checkpoint.MemoryFileName, checkpoint.StateFileName} {
		if e := os.Remove(filepath.Join(source, n)); e != nil {
			t.Fatal(e)
		}
	}
	seals, e := prepareCheckpointColdDisks(context.Background(), p, c, sourceRoot)
	if e != nil {
		t.Fatal(e)
	}
	if seals.Root.Inode == seals.Data.Inode || seals.Root.SHA256 != m.Artifacts.Root.SHA256 || seals.Data.SHA256 != m.Artifacts.Data.SHA256 {
		t.Fatal("clone provenance")
	}
	if e = verifyCheckpointColdDisks(context.Background(), p, c, seals); e != nil {
		t.Fatal(e)
	}
	target := filepath.Join(p.Workspace, "persistent-disks", c.Identity.OperationID, "jails", "firecracker", c.Identity.OperationID, "root")
	names, e := os.ReadDir(target)
	if e != nil || len(names) != 2 {
		t.Fatal("unexpected boot input", e)
	}
	// Never overwrite/adopt an existing target, even for the same immutable command.
	if _, e = prepareCheckpointColdDisks(context.Background(), p, c, sourceRoot); e == nil {
		t.Fatal("adopted existing clone")
	}
	if e = os.WriteFile(filepath.Join(target, checkpoint.DataFileName), []byte("tampered"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = verifyCheckpointColdDisks(context.Background(), p, c, seals); e == nil {
		t.Fatal("changed private clone accepted")
	}
}

func TestCheckpointColdRejectsChangedSourceWithoutLaunch(t *testing.T) {
	for _, kind := range []string{"hash", "symlink", "hardlink", "mode", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			p, m, source := checkpointCleanupFileFixture(t)
			p.UID = 61011
			p.GID = 61012
			c, _ := coldRecoveryFixture()
			c.Abort.Command.Resume.Manifest = m
			if e := os.Mkdir(filepath.Join(p.Workspace, "checkpoint-cold-recovery"), 0700); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(source, checkpoint.RootFileName)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch kind {
			case "hash":
				if e := os.WriteFile(path, []byte("wrong"), 0600); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(checkpoint.DataFileName, path); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(path, filepath.Join(source, "other")); e != nil {
					t.Fatal(e)
				}
			case "mode":
				if e := os.Chmod(path, 0644); e != nil {
					t.Fatal(e)
				}
			case "cancel":
				cancel()
			}
			if _, e := prepareCheckpointColdDisks(ctx, p, c, filepath.Dir(source)); e == nil {
				t.Fatal("unsafe source accepted")
			}
			if _, e := os.Lstat(filepath.Join(p.Workspace, "persistent", c.Identity.OperationID+".intent.json")); !os.IsNotExist(e) {
				t.Fatal("materializer launched runtime", e)
			}
			if _, e := os.Lstat(path); e != nil {
				t.Fatal("source removed", e)
			}
		})
	}
}

// Replace one name with an identical file during a successful clone.
// The originals stay available and the helper must not adopt a substitute.
func TestCheckpointColdCloneIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		at     int
		source bool
		disk   string
	}{
		{"root_target", 1, false, checkpoint.RootFileName},
		{"data_target", 2, false, checkpoint.DataFileName},
		{"earlier_target", 2, false, checkpoint.RootFileName},
		{"later_source", 1, true, checkpoint.DataFileName},
		{"earlier_source", 2, true, checkpoint.RootFileName},
		{"source_directory", 2, true, ""},
		{"target_directory", 2, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, m, source := checkpointCleanupFileFixture(t)
			p.UID, p.GID = 61011, 61012
			c, _ := coldRecoveryFixture()
			c.Abort.Command.Resume.Manifest = m
			records := filepath.Join(p.Workspace, "checkpoint-cold-recovery")
			if err := os.Mkdir(records, 0700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(p.Workspace, filepath.Join(coldDiskComponents(c.Identity.OperationID)...))
			dir := target
			if tc.source {
				dir = source
			}
			name := filepath.Join(dir, tc.disk)
			original := filepath.Join(p.Workspace, "original")
			saved := checkpointColdDiskClone
			defer func() { checkpointColdDiskClone = saved }()
			calls := 0
			checkpointColdDiskClone = func(dst, src int) error {
				if err := saved(dst, src); err != nil {
					return err
				}
				calls++
				if calls != tc.at {
					return nil
				}
				if tc.disk == "" {
					if err := os.Rename(dir, original); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(dir, 0700); err != nil {
						t.Fatal(err)
					}
					return nil
				}
				data, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.Rename(name, original); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(name, data, 0600); err != nil {
					t.Fatal(err)
				}
				if !tc.source {
					if err = os.Chown(name, int(p.UID), int(p.GID)); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			}
			_, err := prepareCheckpointColdDisks(t.Context(), p, c, filepath.Dir(source))
			if !errors.Is(err, ErrRecoveryRequired) || calls != tc.at {
				t.Fatal("replacement was not refused at clone boundary", calls, err)
			}
			a, err := os.Stat(original)
			if err != nil {
				t.Fatal(err)
			}
			b, err := os.Stat(name)
			if err != nil || os.SameFile(a, b) || tc.disk != "" && a.Size() != b.Size() {
				t.Fatal("original or substitute changed", err)
			}
			for _, marker := range []string{"prepared.json", "launch.json"} {
				if _, err = os.Stat(filepath.Join(records, marker)); !os.IsNotExist(err) {
					t.Fatal("unexpected marker", marker, err)
				}
			}
		})
	}
}

func TestCheckpointColdVerifyAllocation(t *testing.T) {
	for _, kind := range []string{"group", "directory", "seal"} {
		t.Run(kind, func(t *testing.T) {
			p, m, source := checkpointCleanupFileFixture(t)
			p.UID, p.GID = 61011, 61012
			c, _ := coldRecoveryFixture()
			c.Abort.Command.Resume.Manifest = m
			if err := os.Mkdir(filepath.Join(p.Workspace, "checkpoint-cold-recovery"), 0700); err != nil {
				t.Fatal(err)
			}
			seals, err := prepareCheckpointColdDisks(t.Context(), p, c, filepath.Dir(source))
			if err != nil {
				t.Fatal(err)
			}
			if err = verifyCheckpointColdDisks(t.Context(), p, c, seals); err != nil {
				t.Fatal("initial verification", err)
			}
			dir := filepath.Join(p.Workspace, filepath.Join(coldDiskComponents(c.Identity.OperationID)...))
			root := filepath.Join(dir, checkpoint.RootFileName)
			switch kind {
			case "group":
				if err = os.Chown(root, -1, 61013); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err = os.Rename(dir, dir+".old"); err != nil {
					t.Fatal(err)
				}
				if err = os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{checkpoint.RootFileName, checkpoint.DataFileName} {
					if err = os.Rename(filepath.Join(dir+".old", name), filepath.Join(dir, name)); err != nil {
						t.Fatal(err)
					}
				}
			case "seal":
				raw, err := os.ReadFile(root)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.Rename(root, root+".old"); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(root, raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err = os.Chown(root, int(p.UID), int(p.GID)); err != nil {
					t.Fatal(err)
				}
				fd, err := openRetainedJail(p.Workspace, c.Identity.OperationID)
				if err != nil {
					t.Fatal(err)
				}
				defer unix.Close(fd)
				f, seal, err := openRetainedDisk(fd, checkpoint.RootFileName, p.UID, seals.Root.Bytes)
				if err != nil {
					t.Fatal(err)
				}
				f.Close()
				seals.Root.Inode = seal.Inode
			}
			if err = verifyCheckpointColdDisks(t.Context(), p, c, seals); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("accepted changed clone", err)
			}
		})
	}
}

func TestCheckpointColdSourceChangedDuringIntent(t *testing.T) {
	p, m, source := checkpointCleanupFileFixture(t)
	p.UID, p.GID = 61011, 61012
	c, _ := coldRecoveryFixture()
	c.Abort.Command.Resume.Manifest = m
	records := filepath.Join(p.Workspace, "checkpoint-cold-recovery")
	if err := os.Mkdir(records, 0700); err != nil {
		t.Fatal(err)
	}
	saved := durableHook
	defer func() { durableHook = saved }()
	changed := false
	durableHook = func(op durableOp) error {
		if !op.Done || op.Err != nil || op.Kind != "fsync" || op.Label != "exclusive:data.ext4.create.json" {
			return nil
		}
		path := filepath.Join(source, checkpoint.DataFileName)
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err = os.Rename(path, path+".original"); err != nil {
			return err
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			return err
		}
		changed = true
		return nil
	}
	_, err := prepareCheckpointColdDisks(t.Context(), p, c, filepath.Dir(source))
	if !changed || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("missed source change during intent", changed, err)
	}
	target := filepath.Join(p.Workspace, filepath.Join(coldDiskComponents(c.Identity.OperationID)...))
	for _, path := range []string{filepath.Join(target, checkpoint.DataFileName), filepath.Join(records, "data.ext4.created.json")} {
		if _, err = os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("allocated DATA after replacement", err)
		}
	}
	plan, err := validateColdAllocation(p, c)
	if err != nil || len(plan.Files) != 1 || plan.Files[0].Name != checkpoint.RootFileName {
		t.Fatal("lost partial root allocation", err)
	}
}

func TestCheckpointColdChangedAfterAllocation(t *testing.T) {
	for _, kind := range []string{"source", "target", "nonempty", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			p, m, source := checkpointCleanupFileFixture(t)
			p.UID, p.GID = 61011, 61012
			c, _ := coldRecoveryFixture()
			c.Abort.Command.Resume.Manifest = m
			records := filepath.Join(p.Workspace, "checkpoint-cold-recovery")
			if err := os.Mkdir(records, 0700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(p.Workspace, filepath.Join(coldDiskComponents(c.Identity.OperationID)...), checkpoint.DataFileName)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			hook, clone := durableHook, checkpointColdDiskClone
			defer func() { durableHook, checkpointColdDiskClone = hook, clone }()
			calls := 0
			checkpointColdDiskClone = func(dst, src int) error { calls++; return clone(dst, src) }
			changed := false
			durableHook = func(op durableOp) error {
				if !op.Done || op.Err != nil || op.Kind != "fsync" || op.Label != "exclusive:data.ext4.created.json" {
					return nil
				}
				changed = true
				switch kind {
				case "cancel":
					cancel()
					return nil
				case "nonempty":
					return os.WriteFile(target, []byte("x"), 0600)
				}
				path := target
				if kind == "source" {
					path = filepath.Join(source, checkpoint.DataFileName)
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				if err = os.Rename(path, path+".original"); err != nil {
					return err
				}
				return os.WriteFile(path, raw, 0600)
			}
			_, err := prepareCheckpointColdDisks(ctx, p, c, filepath.Dir(source))
			want := ErrRecoveryRequired
			if kind == "cancel" {
				want = context.Canceled
			}
			if !changed || calls != 1 || !errors.Is(err, want) {
				t.Fatal("DATA clone after receipt change", changed, calls, err)
			}
			if kind == "target" {
				target += ".original"
			}
			st, err := os.Stat(target)
			if err != nil || kind != "nonempty" && st.Size() != 0 || kind == "nonempty" && st.Size() != 1 {
				t.Fatal("DATA changed", err)
			}
			for _, marker := range []string{"prepared.json", "launch.json"} {
				if _, err = os.Stat(filepath.Join(records, marker)); !os.IsNotExist(err) {
					t.Fatal("unexpected marker", marker, err)
				}
			}
		})
	}
}
