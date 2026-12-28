package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the Python receipt comparison with the actual journal field
// order, optional shutdown fields, and hashes from the Go writer.
func TestSnapshotCaptureReview(t *testing.T) {
	python := os.Getenv("SHAPEBOX_TEST_PYTHON")
	if python == "" {
		t.Skip("set SHAPEBOX_TEST_PYTHON for the capture review")
	}
	if !filepath.IsAbs(python) {
		t.Fatal("absolute Python executable required")
	}
	status := stoppedObservation(observationFixture())
	proof := shutdownTestEvidence(status)
	fs := FilesystemCleanEvidence{Version: 1, Scope: "ext4_superblock_clean_v1", UUID: strings.Repeat("a", 32), FilesystemBytes: 128 << 20, BlockSize: 4096, SuperblockSHA256: strings.Repeat("b", 64), CleanlyUnmounted: true, ChecksumVerified: true, OrphansAbsent: true, ErrorsAbsent: true}
	data := fs
	data.UUID = strings.Repeat("c", 32)
	proof.RootFilesystem, proof.DataFilesystem = &fs, &data
	status.Shutdown = &proof
	r := snapshotTestRecord()
	r.Command.StopOperationID = proof.StopOperationID
	r.Command.ShutdownEvidenceSHA256 = ShutdownEvidenceSHA256(proof)
	r.Command.IssuedAt = status.StoppedAt.Add(time.Nanosecond).UTC()
	r.Command.OperationID = strings.Repeat("e", 32)
	r.Command.SnapshotID = strings.Repeat("f", 32)
	r.Command.SourceAssignmentID = strings.Repeat("2", 32)
	r.Manifest.Command = r.Command
	r.Manifest.CreatedAt = r.Command.IssuedAt.Add(time.Second)
	r.Root.Bytes, r.Data.Bytes = fs.FilesystemBytes, data.FilesystemBytes
	r.Manifest.Root.Bytes, r.Manifest.Data.Bytes = r.Root.Bytes, r.Data.Bytes
	if !status.ValidObservation() || !r.valid() {
		t.Fatal("invalid capture fixture")
	}
	seals := snapshotPairSeal{Root: r.Root, Data: r.Data, ManifestSHA256: r.Manifest.SHA256()}
	seals.Root.Inode += 10
	seals.Data.Inode += 10
	raw, err := json.Marshal([]any{status, r, seals})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-IB", "-W", "error", "testdata/snapshot_capture_review.py")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != "capture matched, 12 changes refused\n" {
		t.Fatalf("capture review: %v\n%s", err, out)
	}
}
