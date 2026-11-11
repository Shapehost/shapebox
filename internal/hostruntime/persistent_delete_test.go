//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func deletionFixture(t *testing.T) (*PersistentManager, PersistentStatus, string) {
	t.Helper()
	m := persistentFixture(t)
	r := historyFixture(t, m, true)
	work := filepath.Join(m.p.Workspace, "persistent-disks", testID)
	if e := os.MkdirAll(filepath.Join(work, "jails", "firecracker", testID, "root"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(work, "jails", "firecracker", testID, "root", "data.ext4"), []byte("retained"), 0600); e != nil {
		t.Fatal(e)
	}
	return m, r, work
}
func TestPersistentDeleteReplayAndTerminalStart(t *testing.T) {
	m, r, work := deletionFixture(t)
	id := strings.Repeat("d", 32)
	receipt, e := m.Delete(context.Background(), testID, r.CommandSHA256, id)
	if e != nil || !receipt.Valid() {
		t.Fatal(receipt, e)
	}
	if _, e = os.Lstat(work); !os.IsNotExist(e) {
		t.Fatal(e)
	}
	again, e := m.Delete(context.Background(), testID, r.CommandSHA256, id)
	if e != nil || again != receipt {
		t.Fatal(again, e)
	}
	if _, e = m.Delete(context.Background(), testID, r.CommandSHA256, strings.Repeat("e", 32)); !errors.Is(e, ErrProfileConflict) {
		t.Fatal(e)
	}
	if _, e = m.Delete(context.Background(), testID, strings.Repeat("b", 64), id); !errors.Is(e, ErrProfileConflict) {
		t.Fatal(e)
	}
	if observed, e := m.Start(context.Background(), testID, r.CommandSHA256); e != nil || observed.State != "stopped" {
		t.Fatal(observed, e)
	}
	history, e := m.history()
	if e != nil {
		t.Fatal(e)
	}
	if count, e := m.retainedCount(history); e != nil || count != 0 {
		t.Fatal(count, e)
	}
}
func TestPersistentDeleteResumesIntentAfterPartialRemoval(t *testing.T) {
	m, r, work := deletionFixture(t)
	id := strings.Repeat("d", 32)
	unexpected := filepath.Join(work, "unexpected")
	if e := os.WriteFile(unexpected, []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := m.Delete(context.Background(), testID, r.CommandSHA256, id); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
	if e := os.Remove(unexpected); e != nil {
		t.Fatal(e)
	}
	// Model a crash after disk unlink but before receipt publication.
	if e := os.RemoveAll(work); e != nil {
		t.Fatal(e)
	}
	if _, e := m.Delete(context.Background(), testID, r.CommandSHA256, strings.Repeat("e", 32)); !errors.Is(e, ErrProfileConflict) {
		t.Fatal(e)
	}
	if receipt, e := m.Delete(context.Background(), testID, r.CommandSHA256, id); e != nil || !receipt.Valid() {
		t.Fatal(receipt, e)
	}
}
func TestPersistentDeleteRefusesSymlink(t *testing.T) {
	m, r, work := deletionFixture(t)
	outside := t.TempDir()
	marker := filepath.Join(outside, "marker")
	if e := os.WriteFile(marker, []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(outside, filepath.Join(work, "jailer")); e != nil {
		t.Fatal(e)
	}
	if _, e := m.Delete(context.Background(), testID, r.CommandSHA256, strings.Repeat("d", 32)); e == nil {
		t.Fatal("symlink accepted")
	}
	if b, e := os.ReadFile(marker); e != nil || string(b) != "keep" {
		t.Fatal(string(b), e)
	}
}
func TestPersistentDeleteRefusesActiveAndUnknown(t *testing.T) {
	m, r, _ := deletionFixture(t)
	m.session = &fakePersistent{}
	m.active = r
	if _, e := m.Delete(context.Background(), testID, r.CommandSHA256, strings.Repeat("d", 32)); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	m.session = nil
	if _, e := m.Delete(context.Background(), strings.Repeat("e", 32), r.CommandSHA256, strings.Repeat("d", 32)); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
}
func TestPersistentDeleteRefusesUnfinished(t *testing.T) {
	m := persistentFixture(t)
	r := historyFixture(t, m, false)
	if _, e := m.Delete(context.Background(), testID, r.CommandSHA256, strings.Repeat("d", 32)); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
}

func TestDeletionAllowsPinnedJailerLayout(t *testing.T) {
	for _, name := range []string{"firecracker", "firecracker.pid"} {
		if !deleteAllowed("jails/firecracker/"+testID+"/root/"+name, 0100000) {
			t.Fatal(name)
		}
	}
	if !deleteAllowed("jails/firecracker/"+testID+"/root/dev/userfaultfd", 0020000) {
		t.Fatal("userfaultfd device rejected")
	}
	if deleteAllowed("jails/firecracker/"+testID+"/root/firecracker", 0120000) {
		t.Fatal("symlink accepted")
	}
}
