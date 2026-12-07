//go:build linux

package nodeclient

// SEC-90: the node agent's journal writers create, rename, remove and fsync
// their records below the journal descriptor (ensureCommandJournal,
// publishJournalRecordAt), as the SEC-86 readers read them. Each writer runs
// the SEC-82 ancestor and root races in writer mode
// (hostpathtest.Record.Writes): the journal directory and the state
// directory are exchanged with a symlink to a faithful copy in the sentinel
// tree while the writer runs, and no record may be created, renamed or
// removed in the copy.

import (
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/guestfile"
	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// sec90Record publishes the fixture's record once with write and returns
// write as the race's writer.
func sec90Record(t *testing.T, c *Client, journal, name string, write func() error) hostpathtest.Record {
	t.Helper()
	if err := write(); err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, journal, name), Refused: sec65Refused, Writes: true, Read: write}
}

func sec90CheckpointState() checkpointState {
	command, result := nodeCheckpointFixture()
	return checkpointState{Version: 1, Phase: "suspend", CheckpointID: command.CheckpointID, SHA256: command.SHA256(), Suspend: &command, Intent: true, SuspendResult: &result}
}

// sec90RetiredExec is an inbox record the CP retired and the agent may
// collect, with the retirement entry that binds it.
func sec90RetiredExec() (execState, guestexec.RetirementEntry) {
	command := nodeExecCommand()
	command.RequestWindowUnix = time.Now().Add(-time.Hour).Unix()
	command.IssuedAt = time.Unix(command.RequestWindowUnix, 0).UTC()
	command.ExpiresAt = command.IssuedAt.Add(5 * time.Minute)
	completion := nodeExecReceipt(command, nodeExecResult(command))
	hash, _ := command.SHA256()
	entry := guestexec.RetirementEntry{ExecID: command.ExecID, CommandSHA256: hash, StartOperationID: command.StartOperationID, RequestWindowUnix: command.RequestWindowUnix, ExpiresAt: command.ExpiresAt, ResultSHA256: completion.ResultSHA256, Status: "completed"}
	s := execState{Version: 1, ID: command.ExecID, Hash: hash, Window: command.RequestWindowUnix, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestexec.ResultLifetime), Intent: true, Retired: true, Collectible: true, Completion: &completion, ResultHash: completion.ResultSHA256}
	return s, entry
}

// sec90SuspendDisposal is a node delivery record of an R4 residue
// disposal: with completed set, its receipt was acknowledged by the CP.
func sec90SuspendDisposal(t *testing.T, completed bool) suspendDisposalRecord {
	t.Helper()
	x := newSuspendDisposalHarness(t)
	r := suspendDisposalRecord{Version: 1, Command: x.command, Intent: true}
	if completed {
		result := hostruntime.SuspendResidueDisposalResult{Version: 1, Command: x.command, CommandSHA256: x.command.SHA256(), Removed: x.command.Observation.Residue, CompletedAt: x.command.IssuedAt}
		r.Result, r.Completed = &result, true
	}
	if !r.valid() {
		t.Fatal("suspend disposal fixture")
	}
	return r
}

// sec90NodeWriters are the writers SEC-90 moved onto descriptors: slice 1's
// here, then slice 2's (sec90Slice2NodeWriters). Each one rewrites the
// record its fixture published (the checkpoint compaction and the exec
// retirement collection rewrite it and then remove it), so the journal
// stays bounded however many calls a race makes.
func sec90NodeWriters() []hostpathtest.Reader {
	return append([]hostpathtest.Reader{
		{Name: "checkpoint-save", Build: func(t *testing.T) hostpathtest.Record {
			c, s := sec65Client(t), sec90CheckpointState()
			return sec90Record(t, c, "checkpoints", s.key()+".json", func() error { return c.saveCheckpoint(s) })
		}},
		{Name: "checkpoint-compact", Build: func(t *testing.T) hostpathtest.Record {
			c, s := sec65Client(t), sec90CheckpointState()
			return sec90Record(t, c, "checkpoints", s.key()+".json", func() error {
				if err := c.saveCheckpoint(s); err != nil {
					return err
				}
				return c.compactCheckpointRecords(map[string]checkpointState{s.key(): s}, func(checkpointState) bool { return true })
			})
		}},
		{Name: "stop", Build: func(t *testing.T) hostpathtest.Record {
			c, command := sec65Client(t), testAssignedCommand()
			s := stopState{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), StopOperationID: strings.Repeat("d", 32)}
			return sec90Record(t, c, "runtime-stops", command.OperationID+".json", func() error { return c.saveStop(s) })
		}},
		{Name: "deletion", Build: func(t *testing.T) hostpathtest.Record {
			c, command := sec65Client(t), testAssignedCommand()
			d := deletionState{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), DeleteOperationID: strings.Repeat("e", 32)}
			return sec90Record(t, c, "runtime-deletions", command.OperationID+".json", func() error { return c.saveDeletion(d) })
		}},
		{Name: "guest-exec", Build: func(t *testing.T) hostpathtest.Record {
			c, command := sec65Client(t), nodeExecCommand()
			receipt := nodeExecReceipt(command, nodeExecResult(command))
			hash, _ := command.SHA256()
			s := execState{Version: 1, ID: command.ExecID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.ExpiresAt.Add(guestexec.ResultLifetime), Intent: true, Retired: true, Completion: &receipt, ResultHash: receipt.ResultSHA256}
			return sec90Record(t, c, "guest-execs", command.ExecID+".json", func() error { return c.saveExec(s) })
		}},
		{Name: "guest-exec-retirement-collect", Build: func(t *testing.T) hostpathtest.Record {
			c := sec65Client(t)
			s, entry := sec90RetiredExec()
			return sec90Record(t, c, "guest-execs", s.ID+".json", func() error {
				if err := c.saveExec(s); err != nil {
					return err
				}
				return c.collectRetiredExecs([]guestexec.RetirementEntry{entry})
			})
		}},
		// CKP-105 S5b: the R4 residue disposal delivery journal, its
		// writer and the prune of acknowledged records.
		{Name: "suspend-disposal-save", Build: func(t *testing.T) hostpathtest.Record {
			c, r := sec65Client(t), sec90SuspendDisposal(t, false)
			return sec90Record(t, c, suspendDisposalDirectory, r.Command.OperationID+".json", func() error { return c.saveSuspendDisposal(r) })
		}},
		{Name: "suspend-disposal-prune", Build: func(t *testing.T) hostpathtest.Record {
			c, r := sec65Client(t), sec90SuspendDisposal(t, true)
			return sec90Record(t, c, suspendDisposalDirectory, r.Command.OperationID+".json", func() error {
				if err := c.saveSuspendDisposal(r); err != nil {
					return err
				}
				return c.pruneCompletedSuspendDisposals()
			})
		}},
		{Name: "guest-file", Build: func(t *testing.T) hostpathtest.Record {
			c, command := sec65Client(t), nodeFileCommand()
			command.Action = guestfile.ActionPut
			command.Data = []byte("non-secret fixture payload")
			command.Size = len(command.Data)
			command.ContentSHA256 = guestfile.ContentHash(command.Data)
			hash, _ := command.SHA256()
			result := nodeFileResult(command)
			s := fileState{Version: 1, ID: command.FileID, Hash: hash, ExpiresAt: command.ExpiresAt, PrivateUntil: command.PayloadExpiresAt(), Intent: true, Command: &command, Result: &result, ResultHash: fileResultHash(result)}
			return sec90Record(t, c, "guest-files", command.FileID+".json", func() error { return c.saveFile(s) })
		}},
	}, sec90Slice2NodeWriters()...)
}

// No node journal writer is a known loser: SEC-90 creates and opens each
// journal by descriptor beneath the pinned state directory and publishes,
// removes and fsyncs its records relative to it.
func TestSEC90AncestorAndRootRacesAgainstNodeJournalWriters(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90NodeWriters(), nil)
}

// SEC-90: the journal directory is created and opened with
// RESOLVE_NO_SYMLINKS, not only RESOLVE_BENEATH. The stop outbox is
// exchanged, while the writer runs, with a relative symlink to a directory
// beneath the state directory (RESOLVE_BENEATH alone would follow it); no
// record may be published there.
func TestSEC90StopWriterRefusesSymlinkBeneathState(t *testing.T) {
	c, command := sec65Client(t), testAssignedCommand()
	s := stopState{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), StopOperationID: strings.Repeat("d", 32)}
	if err := c.saveStop(s); err != nil {
		t.Fatal(err)
	}
	state := c.cfg.StateDirectory
	dir := filepath.Join(state, "runtime-stops")
	other := filepath.Join(state, "runtime-stops-other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	alt := filepath.Join(filepath.Dir(state), "alt")
	if err := os.Symlink("runtime-stops-other", alt); err != nil {
		t.Fatal(err)
	}
	if bad := hostpathtest.ExchangeLoop(t, dir, alt, 2*time.Second, func() string {
		if err := c.saveStop(s); err != nil && !sec65Refused(err) {
			return "untyped refusal: " + err.Error()
		}
		if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
			return "published through a symlink beneath the state directory"
		}
		return ""
	}); bad != "" {
		t.Fatal(bad)
	}
}

// SEC-90: publishJournalRecordAt creates, renames, removes and fsyncs below
// the descriptor it is given. The opened journal is moved away; then either
// a directory holding the same names takes its path ("replaced") or nothing
// does ("missing"). The record must be published in the opened directory
// only, with no temporary file left in either, and the publication must
// not depend on the path (a path fsync, rename or create fails "missing").
func TestSEC90PublishActsBelowDescriptor(t *testing.T) {
	for _, phase := range []string{"replaced", "missing"} {
		t.Run(phase, func(t *testing.T) {
			state := t.TempDir()
			path := filepath.Join(state, "guest-execs")
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(path, "r.json"), []byte("old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			dir, err := openCommandJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			moved := filepath.Join(state, "opened")
			if err = os.Rename(path, moved); err != nil {
				t.Fatal(err)
			}
			if phase == "replaced" {
				if err = os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(path, "r.json"), []byte("old\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err = publishJournalRecordAt(dir, "r.json", []byte("new\n")); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(filepath.Join(moved, "r.json")); err != nil || string(got) != "new\n" {
				t.Errorf("opened directory: %q %v", got, err)
			}
			if phase == "replaced" {
				if got, err := os.ReadFile(filepath.Join(path, "r.json")); err != nil || string(got) != "old\n" {
					t.Errorf("directory at the path: %q %v", got, err)
				}
			}
			for _, d := range []string{moved, path} {
				entries, err := os.ReadDir(d)
				if os.IsNotExist(err) && d == path && phase == "missing" {
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				var names []string
				for _, e := range entries {
					names = append(names, e.Name())
				}
				if !slices.Equal(names, []string{"r.json"}) {
					t.Errorf("%s holds %v, want only r.json", d, names)
				}
			}
		})
	}
}

// SEC-90: every writer makes the checks ensureCommandInbox made by path on
// the descriptors. It refuses a journal directory that is not mode 0700 or
// not owned by the agent, and a state directory owned by another user, with
// its typed refusal, before it publishes; the restored tree is written
// again.
func TestSEC90JournalWritersCheckOnDescriptor(t *testing.T) {
	for _, r := range sec90NodeWriters() {
		t.Run(r.Name, func(t *testing.T) {
			fx := r.Build(t)
			journal := filepath.Dir(fx.Target)
			type change struct {
				name    string
				apply   func() error
				restore func() error
				want    error
			}
			changes := []change{
				{"journal-mode-0750", func() error { return os.Chmod(journal, 0o750) }, func() error { return os.Chmod(journal, 0o700) }, errUnsafeCommandInbox},
				{"journal-mode-0711", func() error { return os.Chmod(journal, 0o711) }, func() error { return os.Chmod(journal, 0o700) }, errUnsafeCommandInbox},
			}
			if os.Geteuid() == 0 {
				uid := os.Geteuid()
				changes = append(changes,
					change{"journal-foreign-owner", func() error { return os.Lchown(journal, 65534, -1) }, func() error { return os.Lchown(journal, uid, -1) }, errUnsafeCommandInbox},
					change{"state-foreign-owner", func() error { return os.Lchown(fx.Root, 65534, -1) }, func() error { return os.Lchown(fx.Root, uid, -1) }, errUnsafeStateDirectory},
				)
			}
			for _, c := range changes {
				if err := c.apply(); err != nil {
					t.Fatal(err)
				}
				before := sec90Names(t, journal)
				err := fx.Read()
				after := sec90Names(t, journal)
				if e := c.restore(); e != nil {
					t.Fatal(e)
				}
				if !errors.Is(err, c.want) {
					t.Errorf("%s: %v, want %v", c.name, err, c.want)
				}
				if !slices.Equal(before, after) {
					t.Errorf("%s: the refused writer changed the journal: %v, then %v", c.name, before, after)
				}
				if err := fx.Read(); err != nil {
					t.Errorf("%s restored: %v", c.name, err)
				}
			}
		})
	}
}

func sec90Names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// SEC-90: every writer closes the state and journal descriptors it opens,
// on success and on refusal (the journal directory group-readable). The
// garbage collector is off while descriptors are counted, so an *os.File
// left to its finalizer counts as a leak.
func TestSEC90NodeWritersCloseDescriptors(t *testing.T) {
	open := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	for _, r := range sec90NodeWriters() {
		t.Run(r.Name, func(t *testing.T) {
			// Each phase writes its own fixture, in a fixed order.
			for _, phase := range []string{"write", "refused"} {
				fx := r.Build(t)
				write := fx.Read
				if phase == "refused" {
					journal := filepath.Dir(fx.Target)
					write = func() error {
						if err := os.Chmod(journal, 0o750); err != nil {
							t.Fatal(err)
						}
						err := fx.Read()
						if e := os.Chmod(journal, 0o700); e != nil {
							t.Fatal(e)
						}
						if !errors.Is(err, errUnsafeCommandInbox) {
							t.Fatalf("refused: %v", err)
						}
						return nil
					}
				}
				if err := write(); err != nil {
					t.Fatalf("%s control: %v", phase, err)
				}
				gc := debug.SetGCPercent(-1)
				before := open()
				for range 20 {
					if err := write(); err != nil {
						t.Fatalf("%s: %v", phase, err)
					}
				}
				after := open()
				debug.SetGCPercent(gc)
				if after > before {
					t.Errorf("%s: %d descriptors open before 20 writes, %d after", phase, before, after)
				}
			}
		})
	}
}

// SEC-90: the checkpoint compaction, the exec retirement collection and the
// suspend disposal prune re-read and remove records below the journal
// descriptor. The opened
// journal is moved away and either a directory holding the same record
// takes its path ("replaced") or nothing does ("missing"); each must remove
// the opened directory's record and leave the one at the path (a removal by
// path would do the opposite, and a re-read by path fails "missing").
func TestSEC90RemovalsActBelowDescriptor(t *testing.T) {
	cp := sec90CheckpointState()
	exec, entry := sec90RetiredExec()
	disposal := sec90SuspendDisposal(t, true)
	for _, c := range []struct {
		name, journal, record string
		save                  func(*Client) error
		remove                func(*os.File) error
	}{
		{"checkpoint-compact", "checkpoints", cp.key() + ".json", func(c *Client) error { return c.saveCheckpoint(cp) }, func(d *os.File) error {
			return compactCheckpointRecordsAt(d, map[string]checkpointState{cp.key(): cp}, func(checkpointState) bool { return true })
		}},
		{"guest-exec-retirement-collect", "guest-execs", exec.ID + ".json", func(c *Client) error { return c.saveExec(exec) }, func(d *os.File) error {
			return collectRetiredExecsAt(d, []guestexec.RetirementEntry{entry})
		}},
		// CKP-105 S5b: the prune of CP-acknowledged disposal records.
		{"suspend-disposal-prune", suspendDisposalDirectory, disposal.Command.OperationID + ".json", func(c *Client) error { return c.saveSuspendDisposal(disposal) }, func(d *os.File) error {
			return pruneCompletedSuspendDisposalsAt(d)
		}},
	} {
		for _, phase := range []string{"replaced", "missing"} {
			t.Run(c.name+"/"+phase, func(t *testing.T) {
				client := sec65Client(t)
				if err := c.save(client); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(client.cfg.StateDirectory, c.journal)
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
					raw, err := os.ReadFile(filepath.Join(moved, c.record))
					if err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(filepath.Join(path, c.record), raw, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if err = c.remove(dir); err != nil {
					t.Fatal(err)
				}
				if _, err = os.Lstat(filepath.Join(moved, c.record)); !os.IsNotExist(err) {
					t.Errorf("the opened journal's record was not removed: %v", err)
				}
				if _, err = os.Lstat(filepath.Join(path, c.record)); phase == "replaced" && err != nil {
					t.Errorf("the record now at the journal's path was removed: %v", err)
				}
			})
		}
	}
}
