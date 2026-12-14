//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// M5-06 S0. A deliberately missing workspace distinguishes the exact
// compatibility gate from later disk checks without starting a runtime.
func TestLocalLaunchRefusesForeignHostAndBoot(t *testing.T) {
	_, m, r := checkpointCommandFixture()
	p := Profile{Workspace: filepath.Join(t.TempDir(), "missing"), RuntimeProfile: &m.Resources, PersistentNetworkMode: m.Source.NetworkMode}
	p.Kernel.SHA256 = m.Source.KernelSHA256
	p.RootFS.SHA256 = m.Source.RootFSSHA256
	p.DataDisk.SHA256 = m.Source.DataDiskSHA256
	p.Firecracker.SHA256 = m.Source.FirecrackerSHA256
	p.Jailer.SHA256 = m.Source.JailerSHA256
	host, boot := m.Compatibility, m.Compatibility
	host.HostID = "foreign-host"
	boot.HostBootID = "12345678-1234-1234-1234-123456789abe"
	for name, c := range map[string]checkpoint.Compatibility{"host": host, "boot": boot, "local": m.Compatibility} {
		t.Run(name, func(t *testing.T) {
			if !c.Valid() {
				t.Fatal("invalid compatibility control")
			}
			want := ErrRecoveryRequired
			if name == "local" {
				want = os.ErrNotExist
			}
			observe := func(context.Context, Profile) (checkpoint.Compatibility, error) { return c, nil }
			backend, err := startCheckpointPersistentSession(t.Context(), p, r.Identity.OperationID, r.SHA256(), m, p.Workspace, observe)
			if backend != nil || !errors.Is(err, want) {
				t.Fatalf("launch error %v, want %v", err, want)
			}
		})
	}
}

// Exercise the warm restore path without a clone substitution. An empty
// CgroupRoot stops the guarded boot before it can touch a runtime.
func TestLocalCheckpointRestorePrivatePayload(t *testing.T) {
	if os.Getenv("SHAPEBOX_XFS_RESTORE_MEASURE") == "1" {
		t.Run("xfs_measure", measureXFSRestore)
		return
	}
	p, m, source := checkpointCleanupFileFixture(t)
	p.UID, p.GID = 61011, 61012
	_, _, r := checkpointCommandFixture()
	id := r.Identity.OperationID
	names := []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName}
	artifacts := []*checkpoint.Artifact{&m.Artifacts.Root, &m.Artifacts.Data, &m.Artifacts.Memory, &m.Artifacts.State}
	var files [4]*os.File
	var original [4][]byte
	for i, name := range names {
		original[i] = bytes.Repeat([]byte{byte('a' + i)}, 8192)
		sum := sha256.Sum256(original[i])
		*artifacts[i] = checkpoint.Artifact{Bytes: int64(len(original[i])), SHA256: hex.EncodeToString(sum[:])}
		path := filepath.Join(source, name)
		if err := os.WriteFile(path, original[i], 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		files[i] = f
	}
	probe := probeReflink(t, files[0].Name(), p.Workspace)
	backend, err := copyCheckpointPayloadAndBoot(t.Context(), p, id, r.SHA256(), m, files, nil)
	if backend != nil {
		t.Fatal("unexpected runtime")
	}
	jail := filepath.Join(p.Workspace, "persistent-disks", id, "jails", "firecracker", id, "root")
	checkBytes := func(t *testing.T, path string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("unexpected payload %s: %v", path, err)
		}
	}
	checkSources := func(t *testing.T) {
		t.Helper()
		for i, f := range files {
			checkBytes(t, f.Name(), original[i])
		}
	}
	checkSources(t)
	if probe != nil {
		if !reflinkUnsupported(probe) || !reflinkUnsupported(err) {
			t.Fatalf("reflink probe %v, warm restore %v", probe, err)
		}
		checkBytes(t, filepath.Join(jail, "root.ext4"), nil)
	}
	t.Run("writable clones", func(t *testing.T) {
		if probe != nil {
			t.Skipf("set SHAPEBOX_CHECKPOINT_TEST_PARENT to a protected filesystem supporting FICLONE: %v", probe)
		}
		if stage, _, _ := CheckpointResumeDiagnostic(err); stage != "runtime_cgroup" {
			t.Fatalf("restore stopped before guarded boot: %v", err)
		}
		dest := []string{"root.ext4", "data.ext4", "checkpoint-memory.bin", "checkpoint-state.bin"}
		want := original
		for i, name := range dest {
			path := filepath.Join(jail, name)
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			st := info.Sys().(*syscall.Stat_t)
			mode, uid, gid := os.FileMode(0444), uint32(0), uint32(os.Getegid())
			if i < 2 {
				mode, uid, gid = 0600, p.UID, p.GID
			}
			if info.Mode() != mode || st.Nlink != 1 || st.Uid != uid || st.Gid != gid {
				t.Fatalf("unexpected restore metadata for %s: mode %v links %d owner %d:%d", name, info.Mode(), st.Nlink, st.Uid, st.Gid)
			}
			checkBytes(t, path, want[i])
		}
		for i, name := range dest[:2] {
			f, err := os.OpenFile(filepath.Join(jail, name), os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			want[i] = bytes.Clone(original[i])
			want[i][4095], want[i][4096] = 1, 2
			_, err = f.WriteAt(want[i][4095:4097], 4095)
			if err == nil {
				err = f.Sync()
			}
			closeErr := f.Close()
			if err != nil || closeErr != nil {
				t.Fatal(err, closeErr)
			}
			for j, other := range dest {
				checkBytes(t, filepath.Join(jail, other), want[j])
			}
			checkSources(t)
		}
	})
}
