//go:build linux

package hostruntime

// SEC-90 slice 3 review (rv998): two move-away cases the slice's own tests
// leave out.
//
//   - The lifecycle fence lists the journal it holds. Moving the journal
//     away makes the fence refuse at its closing entry check whichever
//     directory it listed, so that test cannot tell a by-path listing
//     apart. Moving the whole workspace keeps the held journal at its name
//     below the pinned workspace, so the closing check passes and only the
//     listing decides. Two more cases keep the listing clean and fail only
//     one closing check each: the held journal moved off its name, and the
//     held journal made group-readable after it was opened.
//   - A retirement-family session keeps its pinned workspace and journal
//     from preparation to execution. A workspace replaced in between must
//     not receive the session's receipt.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// sec90ReviewWorkspace is a workspace whose journal holds files (name to
// bytes).
func sec90ReviewWorkspace(t *testing.T, workspace string, files map[string]string) {
	t.Helper()
	journal := filepath.Join(workspace, checkpointJournalName)
	for _, d := range []string{workspace, journal} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(journal, name), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSEC90LifecycleFenceListsHeldJournalAfterWorkspaceMove(t *testing.T) {
	// An unsettled suspend intent keeps the fence; an empty journal does
	// not.
	blocking := map[string]string{strings.Repeat("1", 32) + ".suspend-intent.json": "{}"}
	for _, c := range []struct {
		name         string
		opened, path map[string]string
		refuse       bool
		// journalOnly moves the journal, not the workspace: the held
		// journal passes the listing, so only the closing entry check
		// refuses.
		journalOnly bool
		// chmod makes the held journal group-readable after it is opened
		// and checked: only the closing mode check refuses.
		chmod bool
	}{
		{name: "opened-journal-blocks", opened: blocking, path: nil, refuse: true},
		{name: "path-journal-blocks", opened: nil, path: blocking, refuse: false},
		{name: "held-journal-off-its-name", opened: nil, path: nil, refuse: true, journalOnly: true},
		{name: "held-journal-not-private", opened: nil, path: nil, refuse: true, chmod: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			workspace := filepath.Join(t.TempDir(), "ws")
			sec90ReviewWorkspace(t, workspace, c.opened)
			journal := filepath.Join(workspace, checkpointJournalName)
			var once sync.Once
			checkpointJournalOpenedHook = func(dir *os.File) {
				if dir.Name() != journal {
					return
				}
				once.Do(func() {
					if c.chmod {
						if err := dir.Chmod(0o750); err != nil {
							t.Error(err)
						}
						return
					}
					if c.journalOnly {
						if err := os.Rename(journal, journal+".opened"); err != nil {
							t.Error(err)
						}
						if err := os.Mkdir(journal, 0o700); err != nil {
							t.Error(err)
						}
						return
					}
					if err := os.Rename(workspace, workspace+".opened"); err != nil {
						t.Error(err)
						return
					}
					sec90ReviewWorkspace(t, workspace, c.path)
				})
			}
			defer func() { checkpointJournalOpenedHook = nil }()
			err := checkpointFence(workspace, false)
			if c.refuse && !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("the fence passed a held journal that is unsettled or no longer at its name: %v", err)
			}
			if !c.refuse && err != nil {
				t.Errorf("the fence judged the journal now at the path, not the held one: %v", err)
			}
		})
	}
}

func TestSEC90SessionKeepsPinnedWorkspaceUntilExecution(t *testing.T) {
	f, c := resumeDisposalFleetFixture(t, false)
	workspace := filepath.Join(f.dir, c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID)
	execution := prepareDisposalFixture(t, f, c)
	moved := workspace + ".opened"
	if err := os.Rename(workspace, moved); err != nil {
		t.Fatal(err)
	}
	sec90ReviewWorkspace(t, workspace, nil)
	_, err := f.disposeCheckpointResume(context.Background(), execution, nil)
	id := c.Retirement.Command.Resume.Identity.OperationID
	if names := sec90DirNames(t, filepath.Join(workspace, checkpointJournalName)); len(names) != 0 {
		t.Errorf("the session wrote into the workspace now at the path: %v", names)
	}
	if names := sec90DirNames(t, workspace); !slices.Equal(names, []string{checkpointJournalName}) {
		t.Errorf("the session changed the workspace now at the path: %v", names)
	}
	if err == nil && !sec90Present(t, filepath.Join(moved, checkpointJournalName, id+".resume-disposed.json")) {
		t.Error("the disposal succeeded but its receipt is not in the session's journal")
	}
	t.Logf("disposal after the workspace was replaced: %v", err)
}

// SEC-90 slice 3 review (rv998): the R4 residue disposal checks the pinned
// workspace and the journal it read its projection from as trusted
// directories, on their descriptors, before it writes its intent (as
// #989's openTrustedJournal did by path). Skipping that check passed every
// helper test: no fixture made the workspace group-writable, or the
// journal not private, after the projection was read.
func TestSEC90ResidueDisposalChecksHeldJournalTrusted(t *testing.T) {
	for _, c := range []struct {
		name    string
		journal bool
		mode    os.FileMode
		want    error
	}{
		{name: "workspace-group-writable", mode: 0o770, want: errUntrustedNamespace},
		{name: "journal-not-private", journal: true, mode: 0o750, want: ErrRecoveryRequired},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newR4Fixture(t)
			workspace := f.x.m.p.Workspace
			journal := filepath.Join(workspace, checkpointJournalName)
			target := workspace
			if c.journal {
				target = journal
			}
			before, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(target, before.Mode().Perm())
			_, err = f.dispose(func(at string) error {
				if at == "classified" {
					if err := os.Chmod(target, c.mode); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			})
			if !errors.Is(err, c.want) {
				t.Errorf("disposal with the %s: %v, want %v", c.name, err, c.want)
			}
			id := f.x.suspend.Source.SuspendOperationID
			if sec90Present(t, filepath.Join(journal, id+suspendDisposeIntentSuffix)) {
				t.Error("the disposal wrote its intent below an untrusted journal")
			}
		})
	}
}

// SEC-90 slice 3 review (rv998): the family probe's absence check
// (checkpoint-deletions in the no-launch proofs) looks below the pinned
// workspace. A by-path check passed every helper test: the slice's probe
// test only checks an entry absent from both directories.
func TestSEC90FamilyProbeAbsenceBelowPinnedWorkspace(t *testing.T) {
	for _, c := range []struct {
		name         string
		pinned, path bool
	}{
		{name: "present-in-pinned-only", pinned: true},
		{name: "present-at-path-only", path: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			workspace := filepath.Join(t.TempDir(), "ws")
			if err := os.Mkdir(workspace, 0o700); err != nil {
				t.Fatal(err)
			}
			if c.pinned {
				if err := os.Mkdir(filepath.Join(workspace, "checkpoint-deletions"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			p, err := openFamilyProbe(workspace)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if err = os.Rename(workspace, workspace+".opened"); err != nil {
				t.Fatal(err)
			}
			if err = os.Mkdir(workspace, 0o700); err != nil {
				t.Fatal(err)
			}
			if c.path {
				if err = os.Mkdir(filepath.Join(workspace, "checkpoint-deletions"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if got := p.absent("checkpoint-deletions"); got != !c.pinned {
				t.Errorf("absent = %v; the pinned workspace has the entry: %v", got, c.pinned)
			}
		})
	}
}

// SEC-90 slice 3 review (rv998): the journal's cleanup-record read
// (readCheckpointCleanupDataAt, used for the .resume-recovery.json records)
// refuses a record with a second name, as the path form did. Dropping the
// link-count check passed every helper test.
func TestSEC90CheckpointCleanupReadRefusesHardLink(t *testing.T) {
	workspace, journal := sec90Journal(t)
	name := strings.Repeat("1", 32) + ".resume-recovery.json"
	if err := os.WriteFile(filepath.Join(journal, name), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	j, err := openCheckpointJournal(workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if _, err = j.cleanupData(name); err != nil {
		t.Fatalf("control: %v", err)
	}
	if err = os.Link(filepath.Join(journal, name), filepath.Join(workspace, "second-name")); err != nil {
		t.Fatal(err)
	}
	if _, err = j.cleanupData(name); !errors.Is(err, ErrRecoveryRequired) {
		t.Errorf("a hard-linked cleanup record was read: %v", err)
	}
	if _, err = j.cleanupFile(name); !errors.Is(err, ErrRecoveryRequired) {
		t.Errorf("a hard-linked cleanup record was read with its barrier: %v", err)
	}
}

// SEC-90 slice 3 review (rv998): a write to an absent journal makes the
// same failing exclusive create, through the durable seam, as the path
// form did, so the durable-boundary matrices count the same operations.
// Returning the ENOENT without the seam passed every helper test: the
// slice's parity test only writes to an existing journal.
func TestSEC90AbsentJournalWriteMatchesPathForm(t *testing.T) {
	value := map[string]string{"v": "x"}
	trace := func(f func() error) ([]string, error) {
		var out []string
		durableHook = func(op durableOp) error {
			out = append(out, fmt.Sprintf("%s %s done=%v", op.Kind, op.Label, op.Done))
			return nil
		}
		defer func() { durableHook = nil }()
		return out, f()
	}
	absent := func() string {
		workspace, journal := sec90Journal(t)
		if err := os.RemoveAll(journal); err != nil {
			t.Fatal(err)
		}
		return workspace
	}
	w1, w2 := absent(), absent()
	want, wantErr := trace(func() error {
		return writeExclusive(filepath.Join(w1, checkpointJournalName), "n.json", value)
	})
	got, gotErr := trace(func() error {
		j, err := openCheckpointJournal(w2)
		if err != nil {
			return err
		}
		defer j.Close()
		return j.write("n.json", value)
	})
	if !os.IsNotExist(wantErr) || !os.IsNotExist(gotErr) {
		t.Fatalf("writes to an absent journal: path %v, descriptor %v", wantErr, gotErr)
	}
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("durable operations\n got %v\nwant %v", got, want)
	}
}
