//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestTransitionAmbiguousOwnedProcessInventory(t *testing.T) {
	for _, kind := range []string{"absent", "real", "effective", "saved", "filesystem", "thread", "malformed", "duplicate", "oversized", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "123")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			status := "Uid:\t0\t0\t0\t0\n"
			switch kind {
			case "real":
				status = "Uid: 61001 0 0 0\n"
			case "effective":
				status = "Uid: 0 61001 0 0\n"
			case "saved":
				status = "Uid: 0 0 61001 0\n"
			case "filesystem":
				status = "Uid: 0 0 0 61001\n"
			case "malformed":
				status = "Uid: 0 0\n"
			case "duplicate":
				status += status
			case "oversized":
				status += string(make([]byte, 65537))
			}
			if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0600); err != nil {
				t.Fatal(err)
			}

			task := filepath.Join(dir, "task", "123")
			if err := os.MkdirAll(task, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(task, "status"), []byte(status), 0600); err != nil {
				t.Fatal(err)
			}
			if kind == "thread" {
				other := filepath.Join(dir, "task", "124")
				if err := os.Mkdir(other, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(other, "status"), []byte("Uid: 0 61001 0 0\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if kind == "cancel" {
				cancel()
			}
			hash, err := transitionOwnedProcessesAbsent(ctx, root, 61001)
			if kind == "absent" {
				if err != nil || !digestPattern.MatchString(hash) {
					t.Fatal("absence", err)
				}
			} else if err == nil {
				t.Fatal("unsafe inventory accepted")
			}
		})
	}
}

func TestTransitionAmbiguousQuarantineBackingKeepsPreparedPins(t *testing.T) {
	m, result, _ := transitionExecutionOnDiskFixture(t, true)
	id := result.Command.Identity.OperationID
	prepared, err := readPersistentPrepared(m.p.Workspace, id)
	if err != nil {
		t.Fatal(err)
	}
	release, err := pinCheckpointRecoveryBackingLocation(context.Background(), m.p, prepared, result.Command.Manifest, false)
	if err != nil {
		t.Fatal("original backing", err)
	}
	release()
	parent := filepath.Join(m.p.Workspace, "checkpoint-transition-ambiguous-quarantine")
	if err = os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(m.p.Workspace, "persistent-disks", id), filepath.Join(parent, id)); err != nil {
		t.Fatal(err)
	}
	if release, err = pinCheckpointRecoveryBacking(context.Background(), m.p, prepared, result.Command.Manifest); err == nil {
		release()
		t.Fatal("original location silently followed quarantine")
	}
	release, err = pinCheckpointRecoveryBackingLocation(context.Background(), m.p, prepared, result.Command.Manifest, true)
	if err != nil {
		t.Fatal("pinned quarantine backing", err)
	}
	release()
	changed := prepared
	changed.Jail.Inode++
	if release, err = pinCheckpointRecoveryBackingLocation(context.Background(), m.p, changed, result.Command.Manifest, true); err == nil {
		release()
		t.Fatal("changed prepared inode accepted")
	}
}
