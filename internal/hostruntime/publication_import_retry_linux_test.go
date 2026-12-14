//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// Interrupt a helper after a synced full data chunk but before its short tail.
// Retry against the same allocated files, as the node does after losing a reply.
func TestPublicationImportRetryAfterWriterExit(t *testing.T) {
	const child = "SHAPEBOX_IMPORT_WRITER_TEST"
	const interrupted = 74
	root := bytes.Repeat([]byte{1}, 4096)
	data := append(bytes.Repeat([]byte{2}, int(snapshotexport.ChunkBytes)), bytes.Repeat([]byte{3}, 4096)...)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if raw := os.Getenv(child); raw != "" {
		var in preparedCrashInput
		if err := json.Unmarshal([]byte(raw), &in); err != nil {
			t.Fatal(err)
		}
		f := preparedReopen(in)
		if err := f.WritePublicationRestoreChunk(ctx, in.Spec, "root", 0, root); err != nil {
			t.Fatal(err)
		}
		if err := f.WritePublicationRestoreChunk(ctx, in.Spec, "data", 0, data[:snapshotexport.ChunkBytes]); err != nil {
			t.Fatal(err)
		}
		os.Exit(interrupted)
	}
	s := publicationTestSpec()
	snap := &s.Source.Snapshot
	snap.Command.InitrdSHA256 = snap.Command.KernelSHA256
	snap.Root = SnapshotDisk{Bytes: int64(len(root)), SHA256: snapshotBytesHash(root)}
	snap.Data = SnapshotDisk{Bytes: int64(len(data)), SHA256: snapshotBytesHash(data)}
	s.Restore.ManifestSHA256 = snap.SHA256()
	p := Profile{Workspace: snapshotProtectedTemp(t), Initrd: &Artifact{SHA256: snap.Command.InitrdSHA256}}
	p.Kernel.SHA256 = snap.Command.KernelSHA256
	p.RootFS.SHA256 = snap.Command.RootFSSHA256
	p.DataDisk.SHA256 = snap.Command.DataDiskSHA256
	_, m := allocatedImport(t, p, s)
	ownership := filepath.Join(m.p.Workspace, "publication-import-disks.json")
	before, err := os.ReadFile(ownership)
	if err != nil {
		t.Fatal(err)
	}
	in := preparedCrashInput{Base: p, Owner: m.p, Spec: s}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPublicationImportRetryAfterWriterExit$")
	cmd.Env = append(os.Environ(), child+"="+string(raw))
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != interrupted {
		t.Fatalf("writer: %v %s", err, out)
	}
	f := preparedReopen(in)
	check := func(state string) {
		t.Helper()
		got, found, err := f.LookupPublicationRestore(ctx, s)
		if err != nil || !found || !got.ValidFor(s) || got.State != state {
			t.Fatal("lookup", got.State, found, err)
		}
	}
	check("receiving")
	begin, err := f.BeginPublicationRestore(ctx, s)
	if err != nil || !begin.ValidFor(s) || begin.State != "receiving" {
		t.Fatal("retry begin", begin.State, err)
	}
	jail := filepath.Join(m.p.Workspace, "persistent-disks", s.Restore.OperationID, "jails", "firecracker", s.Restore.OperationID, "root")
	rootBytes, err := os.ReadFile(filepath.Join(jail, "root.ext4"))
	if err != nil || !bytes.Equal(rootBytes, root) {
		t.Fatal("interrupted root mismatch", err)
	}
	prefix, err := os.ReadFile(filepath.Join(jail, "data.ext4"))
	if err != nil || len(prefix) != len(data) || !bytes.Equal(prefix[:snapshotexport.ChunkBytes], data[:snapshotexport.ChunkBytes]) || !bytes.Equal(prefix[snapshotexport.ChunkBytes:], make([]byte, 4096)) {
		t.Fatal("interrupted data mismatch", err)
	}
	for _, fault := range []string{"missing", "corrupt"} {
		if fault == "corrupt" {
			if err := f.WritePublicationRestoreChunk(ctx, s, "data", 1, root); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := f.SealPublicationRestore(ctx, s); !errors.Is(err, ErrRecoveryRequired) || got.State != "" {
			t.Fatal(fault, "tail returned unexpected seal result", got.State, err)
		}
		check("receiving")
	}
	for _, part := range []struct {
		role    string
		index   int64
		payload []byte
	}{{"root", 0, root}, {"data", 0, data[:snapshotexport.ChunkBytes]}, {"data", 1, data[snapshotexport.ChunkBytes:]}} {
		if err := f.WritePublicationRestoreChunk(ctx, s, part.role, part.index, part.payload); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.SealPublicationRestore(ctx, s)
	if err != nil || got.State != "prepared" || !got.ValidFor(s) {
		t.Fatal("retry seal", got.State, err)
	}
	f = preparedReopen(in)
	check("prepared")
	after, err := os.ReadFile(ownership)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("disk ownership changed across retry", err)
	}
	if err := f.WritePublicationRestoreChunk(ctx, s, "data", 1, root); err == nil {
		t.Fatal("late write accepted")
	}
}
