//go:build linux

package nodeclient

// SEC-90 slice 2 review (rv994): mutants that passed the slice 2 suites.
// The readers' ".pending-" repairs and the publication restore's re-reads
// act below the descriptor they opened, and the listing bounds and the
// empty-journal case of the descriptor ReadDir hold.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/ccycv/agents-cloud/internal/machines"
)

// sec90Overwrite runs hook, then replaces the file at path (planted by the
// hook's copy) with data.
func sec90Overwrite(t *testing.T, hook func(*os.File), path string, data []byte) func(*os.File) {
	return func(dir *os.File) {
		hook(dir)
		if _, err := os.Lstat(path); err != nil {
			return
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Error(err)
		}
	}
}

// The readers remove an unpublished ".pending-" file below the journal
// descriptor. The opened journal is moved away and a copy of it takes its
// path: the opened journal's pending file must go and the copy's stay (an
// unlink by path does the opposite), and the opened journal must be fsynced
// after the removal.
func TestSEC90ReaderRepairsUnlinkBelowDescriptor(t *testing.T) {
	for _, r := range []struct {
		journal string
		read    func(*Client) error
	}{
		{"runtime-reports", func(c *Client) error {
			_, err := c.readRuntimeReports(map[string]machines.Command{})
			return err
		}},
		{"snapshots", func(c *Client) error {
			_, err := c.readSnapshots(context.Background())
			return err
		}},
		{"publications", func(c *Client) error {
			_, err := c.readPublications(context.Background())
			return err
		}},
		{"publication-restores", func(c *Client) error {
			return c.auditPublicationRestores(context.Background(), map[string]machines.Command{})
		}},
	} {
		t.Run(r.journal, func(t *testing.T) {
			c := sec65Client(t)
			path := filepath.Join(c.cfg.StateDirectory, r.journal)
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			const pending = ".pending-0123456789abcdef"
			if err := os.WriteFile(filepath.Join(path, pending), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			ino := sec90Ino(t, path)
			moved := sec90OnOpen(t, c.cfg.StateDirectory, r.journal, true)
			// The repair is made durable: the opened journal is fsynced
			// after the pending file is gone from it.
			synced := false
			journalSyncHook = func(f *os.File) error {
				var st unix.Stat_t
				if err := unix.Fstat(int(f.Fd()), &st); err != nil {
					return err
				}
				if st.Ino == ino {
					_, err := os.Lstat(filepath.Join(moved, pending))
					synced = synced || os.IsNotExist(err)
				}
				return nil
			}
			t.Cleanup(func() { journalSyncHook = nil })
			if err := r.read(c); err != nil {
				t.Fatal(err)
			}
			journalSyncHook = nil
			if !synced {
				t.Error("the opened journal was not fsynced after the repair")
			}
			if sec90Exists(t, filepath.Join(moved, pending)) {
				t.Error("the opened journal's pending file was not removed")
			}
			if !sec90Exists(t, filepath.Join(path, pending)) {
				t.Error("the pending file now at the journal's path was removed")
			}
		})
	}
}

// savePublicationRestore and auditPublicationRestores read the existing
// record below the journal descriptor they hold, never through a journal
// reopened by path. The opened journal is moved away and a copy whose
// record is corrupt takes its path: both calls must still succeed.
func TestSEC90PublicationRestoreRereadsBelowDescriptor(t *testing.T) {
	for _, phase := range []string{"save", "audit"} {
		t.Run(phase, func(t *testing.T) {
			c := sec65Client(t)
			command, _ := publicationRestoreFixture(t)
			spec, err := command.PublicationRestoreSpec()
			if err != nil {
				t.Fatal(err)
			}
			s := publicationRestoreState{Version: 1, Spec: spec}
			if err = c.savePublicationRestore(command, s); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(c.cfg.StateDirectory, "publication-restores")
			moved := sec90OnOpen(t, c.cfg.StateDirectory, "publication-restores", true)
			journalOpenedHook = sec90Overwrite(t, journalOpenedHook, filepath.Join(path, command.OperationID+".json"), []byte("{"))
			if phase == "save" {
				err = c.savePublicationRestore(command, s)
			} else {
				err = c.auditPublicationRestores(context.Background(), map[string]machines.Command{command.OperationID: command})
			}
			if err != nil {
				t.Fatalf("%s read the journal at its path: %v", phase, err)
			}
			if !sec90Exists(t, filepath.Join(moved, command.OperationID+".json")) {
				t.Error("the opened journal lost its record")
			}
		})
	}
}

// The inbox and the runtime reports list at most 2049 names below the
// descriptor: a 2049th entry is refused as over the bound, and an existing
// empty journal (ReadDir's io.EOF) reads as empty.
func TestSEC90ListingBoundAndEmptyJournal(t *testing.T) {
	c := sec65Client(t)
	inbox := filepath.Join(c.cfg.StateDirectory, "command-inbox")
	reports := filepath.Join(c.cfg.StateDirectory, "runtime-reports")
	for _, d := range []string{inbox, reports} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if n, r, err := CommandInboxRecords(c.cfg.StateDirectory); err != nil || n != 0 || r != 0 {
		t.Fatalf("empty inbox counted %d %d: %v", n, r, err)
	}
	if commands, receipts, err := c.readCommandInbox(inbox); err != nil || len(commands) != 0 || len(receipts) != 0 {
		t.Fatalf("empty inbox read %v %v: %v", commands, receipts, err)
	}
	if got, err := c.readRuntimeReports(map[string]machines.Command{}); err != nil || len(got) != 0 {
		t.Fatalf("empty runtime reports read %v: %v", got, err)
	}
	for _, d := range []string{inbox, reports} {
		for i := range 2049 {
			if err := os.WriteFile(filepath.Join(d, fmt.Sprintf("%032x.json", i)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, _, err := c.readCommandInbox(inbox); err == nil || !strings.Contains(err.Error(), "exceeds bound") {
		t.Errorf("inbox of 2049 entries: %v", err)
	}
	if _, _, err := CommandInboxRecords(c.cfg.StateDirectory); err == nil {
		t.Error("inbox of 2049 entries counted")
	}
	if _, err := c.readRuntimeReports(map[string]machines.Command{}); err == nil || !strings.Contains(err.Error(), "exceeds bound") {
		t.Errorf("runtime reports of 2049 entries: %v", err)
	}
}
