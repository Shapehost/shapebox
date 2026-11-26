//go:build linux

package hostruntime

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// TestOpenOwnedCheckpointStoreNeedsTheManagersHeldLock pins that the only
// mutable-store constructor proves the manager's own lock and never stands in
// for it: a manager without its lock, or whose workspace is locked by another
// handle, gets no mutable store (CKP-16).
func TestOpenOwnedCheckpointStoreNeedsTheManagersHeldLock(t *testing.T) {
	workspace := filepath.Join(t.TempDir(), "owner")
	if e := os.MkdirAll(filepath.Join(workspace, "checkpoint-artifacts"), 0700); e != nil {
		t.Fatal(e)
	}
	m := &PersistentManager{p: Profile{Workspace: workspace}}
	if s, e := m.openOwnedCheckpointStore(); !errors.Is(e, checkpoint.ErrOwnerLock) {
		if s != nil {
			s.Close()
		}
		t.Fatal("manager without its owner lock opened a mutable store", e)
	}
	// Another handle holds the workspace lock; this manager's handle does not.
	other, e := persistentLock(workspace)
	if e != nil {
		t.Fatal(e)
	}
	fd, e := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	m.lock = os.NewFile(uintptr(fd), workspace)
	if s, e := m.openOwnedCheckpointStore(); !errors.Is(e, checkpoint.ErrOwnerLock) {
		if s != nil {
			s.Close()
		}
		t.Fatal("manager opened a mutable store under another handle's lock", e)
	}
	m.releaseLock()
	other.Close()
	if m.lock, e = persistentLock(workspace); e != nil {
		t.Fatal(e)
	}
	s, e := m.openOwnedCheckpointStore()
	if e != nil {
		t.Fatal("manager holding its owner lock", e)
	}
	s.Close()
	m.releaseLock()
}
