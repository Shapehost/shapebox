//go:build linux

package nodeclient

// SEC-90 slice 2. The node agent's other journals (the command inbox, the
// runtime reports, the snapshot and publication journals, the publication
// restores and the suspend failures) are created, read, written, removed
// and fsynced below their journal descriptor, opened beneath the pinned
// state directory, as the slice 1 writers are. Their writers join the SEC-90
// writer races (sec90NodeWriters) and their readers the SEC-82 reader races
// (sec90NodeReaders).
//
// The slice 1 review left survivors that no test could see: a dropped fsync
// (no seam observed one) and seven reads, stats and mkdirs that would still
// pass by path. journalSyncHook now sees every barrier of these journals and
// journalOpenedHook lets a test move an opened journal away inside a product
// call, so both are tested here.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

func sec90RuntimeReport(command machines.Command) runtimeReportState {
	return runtimeReportState{Version: 1, Report: machines.RuntimeObservation{ReportKey: strings.Repeat("6", 32), OperationID: command.OperationID, CommandSHA256: command.SHA256(), ObservedAt: time.Now().UTC(), Status: runtimeStatusFixture(command)}}
}

func sec90Snapshot() snapshotState {
	command, _ := nodeSnapshotFixture()
	return snapshotState{Version: 1, Command: command, CommandSHA256: command.SHA256(), Intent: true}
}

func sec90Publication() publicationState {
	command := nodePublicationCommand()
	return publicationState{Version: 1, Command: command, CommandSHA256: command.SHA256(), Intent: true}
}

func sec90SuspendFailure() suspendFailureRecord {
	return suspendFailureRecord{Version: 1, CheckpointID: strings.Repeat("c", 32), CommandSHA256: strings.Repeat("d", 64), Cause: hostruntime.FailureCause{Version: 1, Stage: "copy", Class: "unknown"}}
}

// sec90Inbox writes the assigned command into the inbox the way
// ReceiveCommand does, by descriptor, and returns the record's name.
func sec90Inbox(c *Client, command machines.Command) (string, error) {
	raw, e := canonicalCommand(command)
	if e != nil {
		return "", e
	}
	inbox, e := c.ensureCommandJournal("command-inbox")
	if e != nil {
		return "", e
	}
	defer inbox.Close()
	name := command.OperationID + ".command.json"
	return name, writeImmutableAt(inbox, name, raw)
}

// sec90Slice2NodeWriters are the writers SEC-90 slice 2 moved onto
// descriptors. Each rewrites (or, for the inbox, replays) the record its
// fixture published, and the prune removes it again, so the journal stays
// bounded however many calls a race makes.
func sec90Slice2NodeWriters() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "command-inbox", Build: func(t *testing.T) hostpathtest.Record {
			c, command := sec65Client(t), testAssignedCommand()
			return sec90Record(t, c, "command-inbox", command.OperationID+".command.json", func() error {
				_, err := sec90Inbox(c, command)
				return err
			})
		}},
		{Name: "runtime-report", Build: func(t *testing.T) hostpathtest.Record {
			c, command := sec65Client(t), testAssignedCommand()
			r := sec90RuntimeReport(command)
			return sec90Record(t, c, "runtime-reports", command.OperationID+".json", func() error { return c.saveRuntimeReport(r) })
		}},
		{Name: "snapshot", Build: func(t *testing.T) hostpathtest.Record {
			c, s := sec65Client(t), sec90Snapshot()
			return sec90Record(t, c, "snapshots", s.Command.OperationID+".json", func() error { return c.saveSnapshot(s) })
		}},
		{Name: "publication", Build: func(t *testing.T) hostpathtest.Record {
			c, s := sec65Client(t), sec90Publication()
			return sec90Record(t, c, "publications", s.Command.PublicationID+".json", func() error { return c.savePublication(s) })
		}},
		{Name: "publication-restore", Build: func(t *testing.T) hostpathtest.Record {
			c := sec65Client(t)
			command, _ := publicationRestoreFixture(t)
			spec, err := command.PublicationRestoreSpec()
			if err != nil {
				t.Fatal(err)
			}
			s := publicationRestoreState{Version: 1, Spec: spec}
			return sec90Record(t, c, "publication-restores", command.OperationID+".json", func() error { return c.savePublicationRestore(command, s) })
		}},
		{Name: "suspend-failure", Build: func(t *testing.T) hostpathtest.Record {
			c, r := sec65Client(t), sec90SuspendFailure()
			return sec90Record(t, c, suspendFailureDirectory, r.CommandSHA256+".json", func() error { return c.saveSuspendFailure(r) })
		}},
		{Name: "suspend-failure-prune", Build: func(t *testing.T) hostpathtest.Record {
			c, r := sec65Client(t), sec90SuspendFailure()
			return sec90Record(t, c, suspendFailureDirectory, r.CommandSHA256+".json", func() error {
				if err := c.saveSuspendFailure(r); err != nil {
					return err
				}
				return c.pruneSuspendFailures(map[string]checkpointState{})
			})
		}},
	}
}

// sec90NodeReaders are the readers SEC-90 slice 2 moved onto descriptors:
// each reads back the record its fixture wrote.
func sec90NodeReaders() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "command-inbox", Build: func(t *testing.T) hostpathtest.Record {
			c, command := sec65Client(t), testAssignedCommand()
			name, err := sec90Inbox(c, command)
			if err != nil {
				t.Fatal(err)
			}
			return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, "command-inbox", name), Refused: sec65Refused, Read: func() error {
				commands, _, err := c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
				if err == nil && commands[command.OperationID].SHA256() != command.SHA256() {
					return fmt.Errorf("command inbox read %+v", commands)
				}
				return err
			}}
		}},
		{Name: "command-inbox-count", Build: func(t *testing.T) hostpathtest.Record {
			c, command := sec65Client(t), testAssignedCommand()
			name, err := sec90Inbox(c, command)
			if err != nil {
				t.Fatal(err)
			}
			return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, "command-inbox", name), Refused: sec65Refused, Read: func() error {
				commands, receipts, err := CommandInboxRecords(c.cfg.StateDirectory)
				if err == nil && (commands != 1 || receipts != 0) {
					return fmt.Errorf("command inbox counted %d %d", commands, receipts)
				}
				return err
			}}
		}},
		{Name: "runtime-reports", Build: func(t *testing.T) hostpathtest.Record {
			c, command := sec65Client(t), testAssignedCommand()
			r := sec90RuntimeReport(command)
			if err := c.saveRuntimeReport(r); err != nil {
				t.Fatal(err)
			}
			return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, "runtime-reports", command.OperationID+".json"), Refused: sec65Refused, Read: func() error {
				got, err := c.readRuntimeReports(map[string]machines.Command{command.OperationID: command})
				if err == nil && got[command.OperationID].Report.ReportKey != r.Report.ReportKey {
					return fmt.Errorf("runtime report read %+v", got)
				}
				return err
			}}
		}},
		{Name: "snapshots", Build: func(t *testing.T) hostpathtest.Record {
			c, s := sec65Client(t), sec90Snapshot()
			if err := c.saveSnapshot(s); err != nil {
				t.Fatal(err)
			}
			return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, "snapshots", s.Command.OperationID+".json"), Nlink: true, Refused: sec65Refused, Read: func() error {
				got, err := c.readSnapshots(context.Background())
				if err == nil && got[s.Command.OperationID].CommandSHA256 != s.CommandSHA256 {
					return fmt.Errorf("snapshot journal read %+v", got)
				}
				return err
			}}
		}},
		{Name: "publications", Build: func(t *testing.T) hostpathtest.Record {
			c, s := sec65Client(t), sec90Publication()
			if err := c.savePublication(s); err != nil {
				t.Fatal(err)
			}
			return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, "publications", s.Command.PublicationID+".json"), Nlink: true, Refused: sec65Refused, Read: func() error {
				got, err := c.readPublications(context.Background())
				if err == nil && got[s.Command.PublicationID].CommandSHA256 != s.CommandSHA256 {
					return fmt.Errorf("publication journal read %+v", got)
				}
				return err
			}}
		}},
		{Name: "publication-restore", Build: func(t *testing.T) hostpathtest.Record {
			c := sec65Client(t)
			command, _ := publicationRestoreFixture(t)
			spec, err := command.PublicationRestoreSpec()
			if err != nil {
				t.Fatal(err)
			}
			if err = c.savePublicationRestore(command, publicationRestoreState{Version: 1, Spec: spec}); err != nil {
				t.Fatal(err)
			}
			return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, "publication-restores", command.OperationID+".json"), Nlink: true, Refused: sec65Refused, Read: func() error {
				_, found, err := c.readPublicationRestore(command)
				if err == nil && !found {
					return errors.New("publication restore record not found")
				}
				return err
			}}
		}},
		{Name: "suspend-failure", Build: func(t *testing.T) hostpathtest.Record {
			c, r := sec65Client(t), sec90SuspendFailure()
			if err := c.saveSuspendFailure(r); err != nil {
				t.Fatal(err)
			}
			return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, suspendFailureDirectory, r.CommandSHA256+".json"), Refused: sec65Refused, Read: func() error {
				got, err := c.readSuspendFailure(checkpointState{CheckpointID: r.CheckpointID, SHA256: r.CommandSHA256})
				if err == nil && got == nil {
					return errors.New("suspend failure record not found")
				}
				return err
			}}
		}},
	}
}

// No slice 2 reader is a known loser: each journal is opened by descriptor
// beneath the pinned state directory and read relative to it.
func TestSEC90AncestorAndRootRacesAgainstNodeJournalReaders(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90NodeReaders(), nil)
}

// sec90OnOpen installs journalOpenedHook for one call: the first journal
// named name that a product call opens is moved away (to name+"-opened")
// and, when replace is set, a directory holding a copy of its records
// takes its path. It returns the moved path.
func sec90OnOpen(t *testing.T, state, name string, replace bool) string {
	t.Helper()
	path := filepath.Join(state, name)
	moved := path + "-opened"
	var once sync.Once
	journalOpenedHook = func(dir *os.File) {
		if dir.Name() != path {
			return
		}
		once.Do(func() {
			if err := os.Rename(path, moved); err != nil {
				t.Error(err)
				return
			}
			if !replace {
				return
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Error(err)
				return
			}
			entries, err := os.ReadDir(moved)
			if err != nil {
				t.Error(err)
				return
			}
			for _, e := range entries {
				raw, err := os.ReadFile(filepath.Join(moved, e.Name()))
				if err == nil {
					err = os.WriteFile(filepath.Join(path, e.Name()), raw, 0o600)
				}
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
	t.Cleanup(func() { journalOpenedHook = nil })
	return moved
}

func sec90Exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// SEC-90 slice 2 (rv979 gap): the journal directory is created below the
// pinned state directory. The state directory is moved away after it is
// pinned and another takes its path: the journal must be created, opened
// and fsynced in the pinned one (a mkdir by path creates it in the other,
// and the open below the pinned directory then fails).
func TestSEC90JournalCreatedBelowPinnedState(t *testing.T) {
	for _, phase := range []string{"replaced", "missing"} {
		t.Run(phase, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(state, 0o700); err != nil {
				t.Fatal(err)
			}
			root, err := openStateRoot(state)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			moved := state + "-opened"
			if err = os.Rename(state, moved); err != nil {
				t.Fatal(err)
			}
			if phase == "replaced" {
				if err = os.Mkdir(state, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			dir, err := ensureJournalBelow(root, "snapshots")
			if err != nil {
				t.Fatal(err)
			}
			dir.Close()
			if !sec90Exists(t, filepath.Join(moved, "snapshots")) {
				t.Error("the journal was not created in the pinned state directory")
			}
			if sec90Exists(t, filepath.Join(state, "snapshots")) {
				t.Error("the journal was created in the directory at the state path")
			}
		})
	}
}

// SEC-90 slice 2 (rv979 gap): saveCheckpoint stats the other records of its
// journal (the aggregate bound) below the journal descriptor. The journal
// is moved away as soon as saveCheckpoint opens it: a stat by path finds no
// record and refuses the inventory.
func TestSEC90CheckpointInventoryStatsBelowDescriptor(t *testing.T) {
	c, s := sec65Client(t), sec90CheckpointState()
	if err := c.saveCheckpoint(s); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(c.cfg.StateDirectory, "checkpoints")
	if err := os.WriteFile(filepath.Join(journal, "other.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	moved := sec90OnOpen(t, c.cfg.StateDirectory, "checkpoints", false)
	if err := c.saveCheckpoint(s); err != nil {
		t.Fatal(err)
	}
	if !sec90Exists(t, filepath.Join(moved, s.key()+".json")) {
		t.Error("the record was not published in the opened journal")
	}
}

// SEC-90 slice 2 (rv979 gap): flushExecRetirement recovers lost completions
// from the inbox records it reads below the inbox descriptor. The inbox is
// moved away as soon as it is opened (nothing, or a copy whose record names
// another command, takes its path): the recovery must read the opened inbox
// and go on to the helper, which this test fails.
func TestSEC90ExecRetirementReadsInboxBelowDescriptor(t *testing.T) {
	for _, phase := range []string{"replaced", "missing"} {
		t.Run(phase, func(t *testing.T) {
			command := nodeExecCommand()
			command.RequestWindowUnix = time.Now().Add(-time.Hour).Unix()
			command.IssuedAt = time.Unix(command.RequestWindowUnix, 0).UTC()
			command.ExpiresAt = command.IssuedAt.Add(5 * time.Minute)
			completion := nodeExecReceipt(command, nodeExecResult(command))
			hash, _ := command.SHA256()
			batch := guestexec.RetirementCommand{Version: 1, RetirementID: strings.Repeat("a", 32), OwnerOperationID: command.StartOperationID, NodeID: command.NodeID, NodeGenerationSHA256: command.NodeGenerationSHA256, Sequence: 1, RejectThroughUnix: time.Now().Add(-30 * time.Minute).Unix(), Entries: []guestexec.RetirementEntry{{ExecID: command.ExecID, CommandSHA256: hash, StartOperationID: command.StartOperationID, RequestWindowUnix: command.RequestWindowUnix, ExpiresAt: command.ExpiresAt, ResultSHA256: completion.ResultSHA256, Status: "completed"}}}
			open, _ := commandClientFixture(t, httpHandlerFunc(t, map[string]any{
				"/v1/nodes/exec/retirement-next":      map[string]any{"retirement": machines.ExecRetirement{Completions: []machines.ExecCompletion{completion}, Command: batch}},
				"/v1/nodes/exec/retirement-authorize": executiongrant.Grant{},
			}))
			c := open()
			defer c.Close()
			c.state.NodeID = command.NodeID
			interrupted := errors.New("sec90 helper stop")
			c.SetRuntimeExecRetirement(func(context.Context, string, guestexec.RetirementCommand, executiongrant.Grant) (guestexec.RetirementReceipt, error) {
				return guestexec.RetirementReceipt{}, interrupted
			})
			state := execState{Version: 1, ID: command.ExecID, Hash: hash, Window: command.RequestWindowUnix, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestexec.ResultLifetime), Intent: true, Retired: true, ResultHash: completion.ResultSHA256}
			if err := c.saveExec(state); err != nil {
				t.Fatal(err)
			}
			moved := sec90OnOpen(t, c.cfg.StateDirectory, "guest-execs", phase == "replaced")
			if phase == "replaced" {
				// The copy at the path names another command: a read by path
				// fails the recovery's binding.
				journalOpenedHook = sec90Tamper(t, journalOpenedHook, filepath.Join(c.cfg.StateDirectory, "guest-execs", command.ExecID+".json"))
			}
			if err := c.flushExecRetirement(context.Background()); !errors.Is(err, interrupted) {
				t.Fatalf("recovery did not reach the helper: %v", err)
			}
			if !sec90Exists(t, filepath.Join(moved, command.ExecID+".json")) {
				t.Error("the opened inbox lost its record")
			}
		})
	}
}

// sec90Tamper runs hook, then rewrites the record at path (planted by the
// hook's copy) with another command hash.
func sec90Tamper(t *testing.T, hook func(*os.File), path string) func(*os.File) {
	return func(dir *os.File) {
		hook(dir)
		raw, err := os.ReadFile(path)
		if err != nil {
			return
		}
		var s execState
		if err = json.Unmarshal(raw, &s); err != nil {
			t.Error(err)
			return
		}
		s.Hash = strings.Repeat("0", 64)
		raw, _ = json.Marshal(s)
		if err = os.WriteFile(path, raw, 0o600); err != nil {
			t.Error(err)
		}
	}
}

// httpHandlerFunc answers each listed path with its JSON value and fails
// the test on any other request.
func httpHandlerFunc(t *testing.T, replies map[string]any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, ok := replies[r.URL.Path]
		if !ok {
			t.Error("unexpected path", r.URL.Path)
			http.Error(w, "bad", 400)
			return
		}
		json.NewEncoder(w).Encode(v)
	}
}

// SEC-90 slice 2: the suspend failure prune and the publication retirement
// remove records below the journal descriptor. The opened journal is moved
// away and a copy of its records takes its path ("replaced") or nothing
// does ("missing"): the opened journal's record must go and the copy's
// stay (an unlink by path does the opposite; a re-read by path fails
// "missing").
func TestSEC90Slice2RemovalsActBelowDescriptor(t *testing.T) {
	retired := retentionRecord(0, 1)
	in, _, ok := publicationTerminal(retired)
	if !ok {
		t.Fatal("fixture record is not terminal")
	}
	failure := sec90SuspendFailure()
	for _, c := range []struct {
		name, journal, record string
		save                  func(*testing.T, *Client)
		remove                func(*Client) error
	}{
		{"suspend-failure-prune", suspendFailureDirectory, failure.CommandSHA256 + ".json", func(t *testing.T, c *Client) {
			if err := c.saveSuspendFailure(failure); err != nil {
				t.Fatal(err)
			}
		}, func(c *Client) error { return c.pruneSuspendFailures(map[string]checkpointState{}) }},
		{"publication-retire", "publications", retired.Command.PublicationID + ".json", func(t *testing.T, c *Client) {
			writeRetentionJournal(t, c, []publicationState{retired})
		}, func(c *Client) error { return c.removePublication(retired, in) }},
	} {
		for _, phase := range []string{"replaced", "missing"} {
			t.Run(c.name+"/"+phase, func(t *testing.T) {
				client := sec65Client(t)
				c.save(t, client)
				moved := sec90OnOpen(t, client.cfg.StateDirectory, c.journal, phase == "replaced")
				if err := c.remove(client); err != nil {
					t.Fatal(err)
				}
				if sec90Exists(t, filepath.Join(moved, c.record)) {
					t.Error("the opened journal's record was not removed")
				}
				if phase == "replaced" && !sec90Exists(t, filepath.Join(client.cfg.StateDirectory, c.journal, c.record)) {
					t.Error("the record now at the journal's path was removed")
				}
			})
		}
	}
}

// sec90Barrier is one fsync a writer made through syncJournal: the object
// made durable ("state", "journal" or "file" and its inode), and what the
// record's path held at that moment (its inode, 0 when absent).
type sec90Barrier struct {
	what     string
	ino      uint64
	recordAt uint64
}

func sec90Ino(t *testing.T, path string) uint64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return 0
		}
		t.Fatal(err)
	}
	return st.Ino
}

// sec90Barriers runs write with journalSyncHook installed and returns the
// barriers it made below the fixture's state directory, in order.
func sec90Barriers(t *testing.T, fx hostpathtest.Record, write func() error) []sec90Barrier {
	t.Helper()
	state, journal := sec90Ino(t, fx.Root), sec90Ino(t, filepath.Dir(fx.Target))
	var mu sync.Mutex
	var out []sec90Barrier
	journalSyncHook = func(f *os.File) error {
		if f.Name() != fx.Root && !strings.HasPrefix(f.Name(), fx.Root+"/") {
			return nil
		}
		var st unix.Stat_t
		if err := unix.Fstat(int(f.Fd()), &st); err != nil {
			return err
		}
		b := sec90Barrier{what: "file", ino: st.Ino, recordAt: sec90Ino(t, fx.Target)}
		switch {
		case st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Ino == state:
			b.what = "state"
		case st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Ino == journal:
			b.what = "journal"
		case st.Mode&unix.S_IFMT == unix.S_IFDIR:
			b.what = "directory"
		}
		mu.Lock()
		out = append(out, b)
		mu.Unlock()
		return nil
	}
	err := write()
	journalSyncHook = nil
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// SEC-90 slice 2 (rv979: 4 dropped fsyncs survived): every node journal
// writer makes its barriers durable in order. It fsyncs the state
// directory once its journal exists (before it publishes), the new
// record's own inode before that inode reaches the record's name, and the
// journal directory last, once the record's name holds its final state:
// the new inode, the immutable record, or no record after a removal.
// Dropping any of these barriers fails here.
func TestSEC90NodeWriterBarriers(t *testing.T) {
	removals := map[string]bool{"checkpoint-compact": true, "guest-exec-retirement-collect": true, "suspend-failure-prune": true, "suspend-disposal-prune": true}
	for _, r := range sec90NodeWriters() {
		t.Run(r.Name, func(t *testing.T) {
			fx := r.Build(t)
			before := sec90Ino(t, fx.Target)
			barriers := sec90Barriers(t, fx, fx.Read)
			after := sec90Ino(t, fx.Target)
			if len(barriers) == 0 {
				t.Fatal("no barrier")
			}
			state := -1
			for i, b := range barriers {
				if b.what == "state" {
					state = i
					break
				}
			}
			if state < 0 {
				t.Errorf("the state directory was not fsynced: %+v", barriers)
			}
			last := barriers[len(barriers)-1]
			if last.what != "journal" {
				t.Errorf("the last barrier is not the journal directory: %+v", barriers)
			}
			switch {
			case removals[r.Name]:
				if after != 0 || last.recordAt != 0 {
					t.Errorf("the journal was fsynced before the removal: %+v", barriers)
				}
			case r.Name == "command-inbox":
				if after != before || last.recordAt != after {
					t.Errorf("the immutable record changed: %d, then %d", before, after)
				}
				if !sec90HasFileBarrier(barriers, after, after) {
					t.Errorf("the immutable record was not fsynced: %+v", barriers)
				}
			default:
				if after == 0 || after == before || last.recordAt != after {
					t.Errorf("the journal was fsynced before the record was published (%d, then %d): %+v", before, after, barriers)
				}
				if !sec90HasFileBarrier(barriers, after, before) {
					t.Errorf("the new record was not fsynced before it was published: %+v", barriers)
				}
				for i, b := range barriers {
					if b.what == "file" && b.ino == after && i < state {
						t.Errorf("the record was fsynced before the state directory: %+v", barriers)
					}
				}
			}
		})
	}
}

// sec90HasFileBarrier reports a fsync of the file inode ino made while the
// record's name held recordAt.
func sec90HasFileBarrier(barriers []sec90Barrier, ino, recordAt uint64) bool {
	for _, b := range barriers {
		if b.what == "file" && b.ino == ino && b.recordAt == recordAt {
			return true
		}
	}
	return false
}

// SEC-90 slice 2: writeImmutableAt, the command inbox writer, creates,
// replays and fsyncs below the journal descriptor. The opened inbox is
// moved away and another directory takes its path ("replaced") or none
// does ("missing"): a new record is created in the opened inbox only, and a
// replay of the record (which the directory at the path lacks) succeeds
// there.
func TestSEC90ImmutableWriteActsBelowDescriptor(t *testing.T) {
	for _, phase := range []string{"replaced", "missing"} {
		t.Run(phase, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "state")
			path := filepath.Join(state, "command-inbox")
			for _, d := range []string{state, path} {
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			dir, err := openCommandJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			moved := path + "-opened"
			if err = os.Rename(path, moved); err != nil {
				t.Fatal(err)
			}
			if phase == "replaced" {
				if err = os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if err = writeImmutableAt(dir, "r.command.json", []byte("{}")); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := os.ReadFile(filepath.Join(moved, "r.command.json")); err != nil || string(got) != "{}" {
				t.Errorf("opened inbox: %q %v", got, err)
			}
			if sec90Exists(t, filepath.Join(path, "r.command.json")) {
				t.Error("the record was created at the inbox's path")
			}
		})
	}
}
