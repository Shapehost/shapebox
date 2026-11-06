//go:build linux

package installer

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func engineFixture(t *testing.T) *applyEngine {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "journal.json")
	j := applyJournal{Version: 1, PlanDigest: "test-plan", Directories: map[string]string{}, Files: map[string]fileAction{}, Phases: map[string]string{}}
	e := &applyEngine{journal: j, journalPath: path}
	if err := atomicOwnedWrite(path, []byte(`{}`), 0600, false); err != nil {
		t.Fatal(err)
	}
	if err := e.save(); err != nil {
		t.Fatal(err)
	}
	return e
}
func TestFileIntentCrashReconcilesAndRejectsConflict(t *testing.T) {
	e := engineFixture(t)
	path := filepath.Join(filepath.Dir(e.journalPath), "agent")
	a := fileAction{ID: "agent", Path: path, Digest: sumBytes([]byte("binary")), Mode: 0555, Data: []byte("binary")}
	e.fail = func(point string) error {
		if point == "after-file-agent" {
			return errors.New("injected crash")
		}
		return nil
	}
	if err := e.file(a); err == nil {
		t.Fatal("injection failed")
	}
	if e.journal.Phases["file-agent"] != "intent" {
		t.Fatal("intent not retained")
	}
	disk, readErr := os.ReadFile(e.journalPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	var restored applyJournal
	if readErr = json.Unmarshal(disk, &restored); readErr != nil {
		t.Fatal(readErr)
	}
	e = &applyEngine{journal: restored, journalPath: e.journalPath}
	if err := e.file(a); err != nil {
		t.Fatal(err)
	}
	if e.journal.Phases["file-agent"] != "complete" {
		t.Fatal("reconcile not recorded")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("foreign"), 0555); err != nil {
		t.Fatal(err)
	}
	if err := e.file(a); err == nil {
		t.Fatal("conflicting existing file overwritten")
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "foreign" {
		t.Fatal("foreign content changed")
	}
}
func TestDirectoryIntentCrashAndForeignRefusal(t *testing.T) {
	e := engineFixture(t)
	path := filepath.Join(filepath.Dir(e.journalPath), "owned")
	e.fail = func(point string) error {
		if point == "after-dir-owned" {
			return errors.New("injected crash")
		}
		return nil
	}
	if err := e.directory(path); err == nil {
		t.Fatal("expected interruption")
	}
	e.fail = nil
	if err := e.directory(path); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(filepath.Dir(path), "foreign")
	if err := os.Mkdir(foreign, 0700); err != nil {
		t.Fatal(err)
	}
	if err := e.directory(foreign); err == nil {
		t.Fatal("adopted foreign empty directory")
	}
}
func TestExclusiveDirectoryLockAndNoReplace(t *testing.T) {
	dir := t.TempDir()
	lock, err := lockApplyDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if second, err := lockApplyDirectory(dir); err == nil {
		second.Close()
		t.Fatal("concurrent apply lock accepted")
	}
	from, to := filepath.Join(dir, "from"), filepath.Join(dir, "to")
	for _, p := range []string{from, to} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := renameAbsent(from, to); err == nil {
		t.Fatal("rename adopted existing empty directory")
	}
	if err := atomicOwnedWrite(filepath.Join(dir, "f"), []byte("first"), 0600, false); err != nil {
		t.Fatal(err)
	}
	if err := atomicOwnedWrite(filepath.Join(dir, "f"), []byte("second"), 0600, false); err == nil {
		t.Fatal("file overwritten")
	}
}
func TestOwnedSymlinkAndFIFORefused(t *testing.T) {
	e := engineFixture(t)
	dir := filepath.Dir(e.journalPath)
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	a := fileAction{ID: "link", Path: link, Digest: sumBytes([]byte("secret")), Mode: 0600}
	e.journal.Files[a.ID] = a
	if err := e.file(a); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := e.directory(link); err == nil {
		t.Fatal("symlink directory accepted")
	}
}

func TestFIFORefusedWithoutBlocking(t *testing.T) {
	e := engineFixture(t)
	fifo := filepath.Join(filepath.Dir(e.journalPath), "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	a := fileAction{ID: "fifo", Path: fifo, Digest: sumBytes(nil), Mode: 0600}
	e.journal.Files[a.ID] = a
	if err := e.file(a); err == nil {
		t.Fatal("FIFO accepted")
	}
}
func TestRootOwnedPathRejectsWritableAncestor(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if err := rootOwnedPath(dir); err == nil {
		t.Fatal("writable namespace accepted")
	}
}
