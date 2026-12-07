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
//     listing decides.
//   - A retirement-family session keeps its pinned workspace and journal
//     from preparation to execution. A workspace replaced in between must
//     not receive the session's receipt.

import (
	"context"
	"errors"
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
	}{
		{name: "opened-journal-blocks", opened: blocking, path: nil, refuse: true},
		{name: "path-journal-blocks", opened: nil, path: blocking, refuse: false},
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
				t.Errorf("the fence missed the held journal's unsettled suspend: %v", err)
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
