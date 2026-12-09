//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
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
