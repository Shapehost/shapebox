//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCheckpointRecoveryPinsImmutableBacking(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned backing required")
	}
	for _, kind := range []string{"valid", "changed", "symlink", "writable", "hardlink", "size", "jail", "foreign-group"} {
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
			case "foreign-group":
				if e := os.Chown(path, 0, os.Getegid()+1); e != nil {
					t.Fatal(e)
				}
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

// The installed helper is UID0/GID61002. Run the real backing checks in a child
// with that service group, without changing the parent process credentials.
func TestCheckpointRecoveryBackingServiceGroup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root child credentials")
	}
	if os.Getenv("SHAPEBOX_CHECKPOINT_GROUP_CHILD") == "1" {
		if os.Getegid() != 61002 {
			t.Fatal("wrong child group")
		}
		TestCheckpointRecoveryPinsImmutableBacking(t)
		return
	}
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	command := exec.Command(executable, "-test.run=^TestCheckpointRecoveryBackingServiceGroup$", "-test.v")
	command.Env = append(os.Environ(), "SHAPEBOX_CHECKPOINT_GROUP_CHILD=1")
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 0, Gid: 61002, Groups: []uint32{61002}}}
	if output, e := command.CombinedOutput(); e != nil {
		t.Fatalf("service group backing: %v\n%s", e, output)
	}
}
