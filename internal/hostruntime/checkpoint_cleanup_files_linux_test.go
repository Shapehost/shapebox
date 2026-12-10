//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func checkpointCleanupFileFixture(t *testing.T) (Profile, checkpoint.Manifest, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("protected cleanup requires root")
	}
	parent := os.Getenv("SHAPEBOX_CHECKPOINT_TEST_PARENT")
	if parent == "" {
		var e error
		parent, e = os.UserHomeDir()
		if e != nil {
			t.Fatal(e)
		}
	}
	dir, e := os.MkdirTemp(parent, ".checkpoint-cleanup-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := Profile{Workspace: dir}
	_, m, _ := checkpointCommandFixture()
	path := filepath.Join(dir, "checkpoint-captures", m.CheckpointID)
	if e = os.MkdirAll(path, 0700); e != nil {
		t.Fatal(e)
	}
	payload := []byte("checkpoint-owned-fixture")
	sum := sha256.Sum256(payload)
	a := checkpoint.Artifact{Bytes: int64(len(payload)), SHA256: hex.EncodeToString(sum[:])}
	m.Artifacts = checkpoint.Artifacts{Root: a, Data: a, Memory: a, State: a}
	for _, name := range []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName} {
		if e = os.WriteFile(filepath.Join(path, name), payload, 0600); e != nil {
			t.Fatal(e)
		}
	}
	return p, m, path
}
func TestCheckpointCaptureCleanupExactReplayAndSubstitution(t *testing.T) {
	p, m, path := checkpointCleanupFileFixture(t)
	if e := checkpointRemoveCapture(context.Background(), p, m); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("capture remains", e)
	}
	if e := checkpointRemoveCapture(context.Background(), p, m); e != nil {
		t.Fatal("completed unlink replay", e)
	}
	if e := os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(path, checkpoint.RootFileName), []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := checkpointRemoveCapture(context.Background(), p, m); e == nil {
		t.Fatal("replacement directory adopted")
	}
	if _, e := os.Stat(filepath.Join(path, checkpoint.RootFileName)); e != nil {
		t.Fatal("replacement removed", e)
	}
}
func TestCheckpointCaptureCleanupRefusesForeignOrChangedEntries(t *testing.T) {
	for _, kind := range []string{"extra", "symlink", "hardlink", "hash", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			p, m, path := checkpointCleanupFileFixture(t)
			root := filepath.Join(path, checkpoint.RootFileName)
			ctx := context.Background()
			switch kind {
			case "extra":
				if e := os.WriteFile(filepath.Join(path, "foreign"), []byte("retain"), 0600); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e := os.Remove(root); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(filepath.Join(path, checkpoint.DataFileName), root); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(root, filepath.Join(p.Workspace, "alias")); e != nil {
					t.Fatal(e)
				}
			case "hash":
				m.Artifacts.Root.SHA256 = strings.Repeat("f", 64)
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if e := checkpointRemoveCapture(ctx, p, m); e == nil {
				t.Fatal("unsafe cleanup accepted")
			}
			if _, e := os.Stat(filepath.Join(path, checkpoint.DataFileName)); e != nil {
				t.Fatal("unplanned payload deleted", e)
			}
		})
	}
}

func TestCheckpointCaptureCleanupAbsentReplayStillBindsArtifacts(t *testing.T) {
	p, m, _ := checkpointCleanupFileFixture(t)
	if err := checkpointRemoveCapture(context.Background(), p, m); err != nil {
		t.Fatal(err)
	}
	changed := m
	changed.Artifacts.Memory.SHA256 = strings.Repeat("a", 64)
	if err := checkpointRemoveCapture(context.Background(), p, changed); err == nil {
		t.Fatal("absent capture accepted a different artifact pin")
	}
	if err := checkpointRemoveCapture(context.Background(), p, m); err != nil {
		t.Fatal("exact replay", err)
	}
}
