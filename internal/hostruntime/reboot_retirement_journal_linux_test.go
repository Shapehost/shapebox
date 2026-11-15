//go:build linux

package hostruntime

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRebootJournalRejectsNonregularWithoutOpening(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected root-owned journal requires root")
	}
	for _, kind := range []string{"fifo", "directory", "symlink", "hardlink", "writable", "regular"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "entry.json")
			switch kind {
			case "fifo":
				if e := unix.Mkfifo(path, 0600); e != nil {
					t.Fatal(e)
				}
			case "directory":
				if e := os.Mkdir(path, 0700); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e := os.Symlink("missing", path); e != nil {
					t.Fatal(e)
				}
			default:
				if e := os.WriteFile(path, []byte(`{"version":1}`), 0600); e != nil {
					t.Fatal(e)
				}
				if kind == "hardlink" {
					if e := os.Link(path, filepath.Join(dir, "alias")); e != nil {
						t.Fatal(e)
					}
				}
				if kind == "writable" {
					if e := os.Chmod(path, 0660); e != nil {
						t.Fatal(e)
					}
				}
			}
			fd, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if e != nil {
				t.Fatal(e)
			}
			defer unix.Close(fd)
			done := make(chan error, 1)
			go func() {
				var v struct {
					Version int `json:"version"`
				}
				done <- readRebootJournal(fd, "entry.json", &v)
			}()
			select {
			case e := <-done:
				if (kind == "regular") != (e == nil) {
					t.Fatal(kind, e)
				}
			case <-time.After(time.Second):
				t.Fatal("nonregular journal blocked reader")
			}
		})
	}
}

func TestRebootJournalPublicationIsExclusiveAndCanonical(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected journal requires root")
	}
	dir := t.TempDir()
	fd, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	value := struct {
		Version int `json:"version"`
	}{1}
	if e = writeRebootJournal(fd, "intent.json", value); e != nil {
		t.Fatal(e)
	}
	value.Version = 2
	if e = writeRebootJournal(fd, "intent.json", value); e != unix.EEXIST {
		t.Fatal("journal replaced", e)
	}
	if e = readRebootJournal(fd, "intent.json", &value); e != nil || value.Version != 1 {
		t.Fatal("original journal lost", value, e)
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 1 || entries[0].Name() != "intent.json" {
		t.Fatal("unexpected published temporary", entries, e)
	}
}
