//go:build linux

package hostruntime

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckpointRecoveryProbeLockNeverCreatesOrAdopts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network.lock")
	if lock, err := checkpointProbePoolLock(path); err == nil || lock != nil {
		t.Fatal("absent lock adopted")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("probe created lock", err)
	}
	if err := os.WriteFile(path, []byte("retained"), 0600); err != nil {
		t.Fatal(err)
	}
	first, err := checkpointProbePoolLock(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := checkpointProbePoolLock(path); !errors.Is(err, ErrBusy) || second != nil {
		t.Fatal("concurrent transaction accepted", err)
	}
	first.Close()
	bytes, err := os.ReadFile(path)
	if err != nil || string(bytes) != "retained" {
		t.Fatal("lock bytes changed", err)
	}
	if err := os.Rename(path, path+".owned"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".owned", path); err != nil {
		t.Fatal(err)
	}
	if lock, err := checkpointProbePoolLock(path); err == nil || lock != nil {
		t.Fatal("symlink adopted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path+".owned", path); err != nil {
		t.Fatal(err)
	}
	if lock, err := checkpointProbePoolLock(path); err == nil || lock != nil {
		t.Fatal("hardlink adopted")
	}
}
