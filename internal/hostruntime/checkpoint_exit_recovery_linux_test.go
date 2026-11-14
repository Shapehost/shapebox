//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckpointRecoveryPinsImmutableBacking(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned backing required")
	}
	for _, kind := range []string{"valid", "changed", "symlink", "writable", "hardlink", "size", "jail"} {
		t.Run(kind, func(t *testing.T) {
			p, _, _, _ := checkpointProjectionFixture(t)
			id := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			jail := filepath.Join(p.Workspace, "persistent-disks", id, "jails", "firecracker", id, "root")
			if e := os.MkdirAll(jail, 0700); e != nil {
				t.Fatal(e)
			}
			var st unix.Stat_t
			if e := unix.Stat(jail, &st); e != nil {
				t.Fatal(e)
			}
			prepared := PersistentOwnership{OperationID: id, Jail: ObjectIdentity{uint64(st.Dev), st.Ino}}
			raw := []byte("immutable backing")
			artifact := checkpoint.Artifact{Bytes: int64(len(raw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
			manifest := checkpoint.Manifest{Artifacts: checkpoint.Artifacts{Memory: artifact, State: artifact}}
			for _, name := range []string{"checkpoint-memory.bin", "checkpoint-state.bin"} {
				if e := os.WriteFile(filepath.Join(jail, name), raw, 0444); e != nil {
					t.Fatal(e)
				}
				if e := os.Chmod(filepath.Join(jail, name), 0444); e != nil {
					t.Fatal(e)
				}
			}
			path := filepath.Join(jail, "checkpoint-memory.bin")
			switch kind {
			case "size":
				manifest.Artifacts.Memory.Bytes++
			case "jail":
				prepared.Jail.Inode++
			case "changed":
				os.Chmod(path, 0600)
				os.WriteFile(path, []byte("different backing"), 0444)
				os.Chmod(path, 0444)
			case "symlink":
				os.Remove(path)
				os.Symlink("checkpoint-state.bin", path)
			case "writable":
				os.Chmod(path, 0644)
			case "hardlink":
				os.Link(path, filepath.Join(jail, "extra"))
			}
			closeBacking, e := pinCheckpointRecoveryBacking(context.Background(), p, prepared, manifest)
			if closeBacking != nil {
				closeBacking()
			}
			if kind == "valid" && e != nil {
				t.Fatal(e)
			}
			if kind != "valid" && e == nil {
				t.Fatal("changed backing accepted")
			}
		})
	}
}
