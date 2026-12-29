//go:build linux

package hostruntime

// SEC-90 slice 3: the helper's persistent-checkpoints journal is held by
// descriptor (checkpointJournal). The projection, the record reads, the
// fences and the writes of one operation act below the journal opened once
// beneath the pinned workspace. Each operation is checked with the opened
// journal (or the pinned workspace) moved away and another directory, or
// nothing, put at its path; with a descriptor count with the garbage
// collector off; against the durable-operation trace of its path form; and
// in the SEC-82 races in reader and writer mode.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// sec90Journal is a workspace whose journal holds r.json with opened bytes.
func sec90Journal(t *testing.T) (workspace, journal string) {
	t.Helper()
	workspace = filepath.Join(t.TempDir(), "ws")
	journal = filepath.Join(workspace, checkpointJournalName)
	for _, d := range []string{workspace, journal} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(journal, "r.json"), []byte(`{"v":"opened"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return workspace, journal
}

// sec90MoveAway moves dir to dir+".opened" and, with replace, puts a
// directory at its path holding files (name to bytes). It returns the moved
// path.
func sec90MoveAway(t *testing.T, dir string, replace bool, files map[string]string) string {
	t.Helper()
	moved := dir + ".opened"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if !replace {
		return moved
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return moved
}

func sec90Present(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// SEC-90 slice 3: every journal operation acts below the descriptor the
// checkpointJournal holds. The opened journal is moved away and a directory
// whose records differ takes its path ("replaced"), or nothing does
// ("missing"). Each operation must see or change the opened journal only.
func TestSEC90CheckpointJournalActsBelowDescriptor(t *testing.T) {
	type op struct {
		name string
		// opened adds records to the opened journal before it is moved.
		opened map[string]string
		run    func(t *testing.T, j *checkpointJournal, workspace, moved, path string)
	}
	readOpened := func(t *testing.T, got []byte, err error) {
		t.Helper()
		if err != nil || string(got) != `{"v":"opened"}` {
			t.Errorf("read %q %v, want the opened journal's record", got, err)
		}
	}
	ops := []op{
		{name: "read", run: func(t *testing.T, j *checkpointJournal, _, _, _ string) {
			got, err := j.read("r.json", true)
			readOpened(t, got, err)
		}},
		{name: "read-file", run: func(t *testing.T, j *checkpointJournal, _, _, _ string) {
			got, err := j.readFile("r.json", true)
			readOpened(t, got, err)
		}},
		{name: "cleanup-data", run: func(t *testing.T, j *checkpointJournal, _, _, _ string) {
			got, err := j.cleanupData("r.json")
			readOpened(t, got, err)
		}},
		{name: "cleanup-file", run: func(t *testing.T, j *checkpointJournal, _, _, _ string) {
			got, err := j.cleanupFile("r.json")
			readOpened(t, got, err)
		}},
		{name: "write", run: func(t *testing.T, j *checkpointJournal, _, moved, path string) {
			if err := j.write("w.json", map[string]int{"v": 1}); err != nil {
				t.Fatal(err)
			}
			if !sec90Present(t, filepath.Join(moved, "w.json")) || sec90Present(t, filepath.Join(path, "w.json")) {
				t.Error("the record was not created in the opened journal only")
			}
		}},
		{name: "lstat", run: func(t *testing.T, j *checkpointJournal, _, _, _ string) {
			if err := j.lstat("only-opened.json"); err != nil {
				t.Errorf("lstat: %v", err)
			}
			if err := j.lstat("only-path.json"); !os.IsNotExist(err) {
				t.Errorf("lstat of a record only at the path: %v", err)
			}
		}, opened: map[string]string{"only-opened.json": "{}"}},
		{name: "names", run: func(t *testing.T, j *checkpointJournal, _, _, _ string) {
			names, err := j.names(16)
			slices.Sort(names)
			if err != nil || !slices.Equal(names, []string{"r.json"}) {
				t.Errorf("names %v %v", names, err)
			}
		}},
		{name: "sync", run: func(t *testing.T, j *checkpointJournal, _, moved, _ string) {
			want := sec90DirIno(t, moved)
			var got []uint64
			durableHook = func(op durableOp) error {
				if op.Kind == "dirfsync" && op.Done && op.FD >= 0 {
					var st unix.Stat_t
					if unix.Fstat(op.FD, &st) == nil {
						got = append(got, st.Ino)
					}
				}
				return nil
			}
			err := j.sync()
			durableHook = nil
			if err != nil || !slices.Equal(got, []uint64{want}) {
				t.Errorf("sync fsynced %v (%v), want the opened journal %d", got, err, want)
			}
		}},
		{name: "ensure-refuses-moved-journal", run: func(t *testing.T, j *checkpointJournal, _, moved, path string) {
			if err := j.ensure(); !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("ensure of a moved journal: %v", err)
			}
			if err := j.writeColdExact("c.json", map[string]int{"v": 1}); !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("cold write into a moved journal: %v", err)
			}
			if sec90Present(t, filepath.Join(moved, "c.json")) || sec90Present(t, filepath.Join(path, "c.json")) {
				t.Error("a refused cold write wrote a record")
			}
		}},
		{name: "projection", opened: map[string]string{}, run: func(t *testing.T, j *checkpointJournal, workspace, moved, _ string) {
			if err := os.Remove(filepath.Join(moved, "r.json")); err != nil {
				t.Fatal(err)
			}
			g, err := readCheckpointAccountingProjectionIn(context.Background(), j, workspace, strings.Repeat("a", 64), runtimeprofile.Shape{}, nil, fullCheckpointHistory)
			if err != nil || g.present {
				t.Errorf("projection of the empty opened journal: present %v, %v", g.present, err)
			}
		}},
		{name: "projection-recovery-record", opened: map[string]string{strings.Repeat("1", 32) + ".resume-recovery.json": "not a record"}, run: func(t *testing.T, j *checkpointJournal, workspace, moved, _ string) {
			if err := os.Remove(filepath.Join(moved, "r.json")); err != nil {
				t.Fatal(err)
			}
			// The opened journal's recovery record is read (it is not a
			// record: a refusal); the directory at the path has none.
			_, err := readCheckpointAccountingProjectionIn(context.Background(), j, workspace, strings.Repeat("a", 64), runtimeprofile.Shape{}, nil, fullCheckpointHistory)
			if !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("projection did not read the opened journal's recovery record: %v", err)
			}
		}},
		{name: "resume-fence", opened: map[string]string{strings.Repeat("1", 32) + ".abort-intent.json": "{}"}, run: func(t *testing.T, j *checkpointJournal, _, _, _ string) {
			if err := checkpointResumeFenceIn(j, strings.Repeat("1", 32)); !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("resume fence missed the opened journal's abort intent: %v", err)
			}
		}},
		{name: "lifecycle-fence", opened: map[string]string{strings.Repeat("1", 32) + ".suspend-intent.json": "{}"}, run: func(t *testing.T, j *checkpointJournal, workspace, _, path string) {
			err := checkpointFenceIn(j, workspace, false)
			if !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("lifecycle fence missed the opened journal's suspend intent: %v", err)
			}
		}},
	}
	for _, o := range ops {
		for _, phase := range []string{"replaced", "missing"} {
			t.Run(o.name+"/"+phase, func(t *testing.T) {
				workspace, journal := sec90Journal(t)
				for name, raw := range o.opened {
					if err := os.WriteFile(filepath.Join(journal, name), []byte(raw), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				j, err := openCheckpointJournal(workspace)
				if err != nil {
					t.Fatal(err)
				}
				defer j.Close()
				moved := sec90MoveAway(t, journal, phase == "replaced", map[string]string{"r.json": `{"v":"path"}`, "only-path.json": "{}", "bad.json": "not a record"})
				o.run(t, j, workspace, moved, journal)
			})
		}
	}
}

func sec90DirIno(t *testing.T, path string) uint64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

// SEC-90 slice 3: a journal opened below a session's pinned workspace
// (openCheckpointJournalIn, the sessions' journal) reads the workspace
// pinned before it was moved away, never the directory now at its path.
func TestSEC90CheckpointJournalBelowPinnedWorkspace(t *testing.T) {
	for _, phase := range []string{"replaced", "missing"} {
		t.Run(phase, func(t *testing.T) {
			workspace, _ := sec90Journal(t)
			if err := os.WriteFile(filepath.Join(workspace, checkpointJournalName, "x.json"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			root, err := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(root)
			moved := sec90MoveAway(t, workspace, phase == "replaced", nil)
			if phase == "replaced" {
				journal := filepath.Join(workspace, checkpointJournalName)
				if err := os.Mkdir(journal, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(journal, "r.json"), []byte(`{"v":"path"}`), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			j, err := openCheckpointJournalIn(root, workspace)
			if err != nil {
				t.Fatal(err)
			}
			got, err := j.read("r.json", true)
			if err != nil || string(got) != `{"v":"opened"}` {
				t.Errorf("record below the pinned workspace: %q %v", got, err)
			}
			if err = j.lstat("x.json"); err != nil {
				t.Errorf("a record of the pinned workspace is missing: %v", err)
			}
			names, err := j.names(16)
			j.Close()
			slices.Sort(names)
			if err != nil || !slices.Equal(names, []string{"r.json", "x.json"}) {
				t.Errorf("listing below the pinned workspace %v %v", names, err)
			}
			_ = moved
		})
	}
}

// sec90OnJournalOpen installs checkpointJournalOpenedHook: the first
// journal of workspace a product call opens is moved away and, with
// replace, a copy of its records takes its path. It returns the moved path.
func sec90OnJournalOpen(t *testing.T, workspace string, replace bool) string {
	return sec90OnJournalOpenBy(t, workspace, replace, "")
}

// sec90OnJournalOpenBy is sec90OnJournalOpen for the first journal opened
// with caller on the stack ("" for any open).
func sec90OnJournalOpenBy(t *testing.T, workspace string, replace bool, caller string) string {
	t.Helper()
	path := filepath.Join(workspace, checkpointJournalName)
	moved := path + ".opened"
	var once sync.Once
	checkpointJournalOpenedHook = func(dir *os.File) {
		if dir.Name() != path || caller != "" && !sec90OnStack(caller) {
			return
		}
		once.Do(func() {
			files := map[string]string{}
			entries, err := os.ReadDir(path)
			if err != nil {
				t.Error(err)
				return
			}
			for _, e := range entries {
				raw, err := os.ReadFile(filepath.Join(path, e.Name()))
				if err != nil {
					t.Error(err)
					return
				}
				files[e.Name()] = string(raw)
			}
			sec90MoveAway(t, path, replace, files)
		})
	}
	t.Cleanup(func() { checkpointJournalOpenedHook = nil })
	return moved
}

func sec90DirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// SEC-90 slice 3: the checkpoint writers read their projection and records
// and write their records below the journal they opened once. The journal
// is moved away as soon as the product call opens it, and a copy of its
// records ("replaced") or nothing ("missing") takes its path. The call must
// succeed, its new records must be in the opened journal, and the
// directory at the path must be unchanged (a projection read by path fails
// "missing"; a write by path lands in the copy).
func TestSEC90CheckpointWritersActBelowOpenedJournal(t *testing.T) {
	cases := []struct {
		name string
		run  func(t *testing.T) (workspace string, call func() error, want []string)
	}{
		{"transition-dead-terminal", func(t *testing.T) (string, func() error, []string) {
			m, e := transitionDeadExecutionFixture(t)
			check := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { return nil }
			id := e.Command.Resume.Identity.OperationID
			return m.p.Workspace, func() error {
				_, err := m.executeTransitionDeadLocked(context.Background(), e, check, check)
				return err
			}, []string{id + ".transition-terminal.json", id + ".resume-exited.json"}
		}},
		{"transition-stop", func(t *testing.T) (string, func() error, []string) {
			m, r, _ := transitionExecutionOnDiskFixture(t)
			backend := &transitionTerminalBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}, runtime: r.Runtime}
			m.session = backend
			m.active = r.Status
			id := r.Command.Identity.OperationID
			return m.p.Workspace, func() error {
				_, err := m.stopCheckpointAuthorizedLocked(context.Background(), id, r.Command.SHA256(), strings.Repeat("e", 32))
				return err
			}, []string{id + ".checkpoint-stop-intent.json", id + ".resume-exited.json", id + ".checkpoint-stopped.json"}
		}},
		{"transition-service-shutdown", func(t *testing.T) (string, func() error, []string) {
			m, r, _ := transitionExecutionOnDiskFixture(t)
			backend := &transitionTerminalBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}, runtime: r.Runtime}
			m.session = backend
			m.active = r.Status
			return m.p.Workspace, func() error {
				handled, err := m.stopCheckpointLocked()
				if err == nil && !handled {
					err = errors.New("not handled")
				}
				return err
			}, []string{r.Command.Identity.OperationID + ".resume-exited.json"}
		}},
		{"suspend-residue-disposal", func(t *testing.T) (string, func() error, []string) {
			f := newR4Fixture(t)
			id := f.x.suspend.Source.SuspendOperationID
			return f.x.m.p.Workspace, func() error {
				_, err := f.dispose(nil)
				return err
			}, []string{id + suspendDisposeIntentSuffix, id + suspendFailedSuffix}
		}},
	}
	for _, c := range cases {
		for _, phase := range []string{"replaced", "missing"} {
			t.Run(c.name+"/"+phase, func(t *testing.T) {
				workspace, call, want := c.run(t)
				path := filepath.Join(workspace, checkpointJournalName)
				before := sec90DirNames(t, path)
				moved := sec90OnJournalOpen(t, workspace, phase == "replaced")
				if err := call(); err != nil {
					t.Fatalf("call: %v", err)
				}
				checkpointJournalOpenedHook = nil
				for _, name := range want {
					if !sec90Present(t, filepath.Join(moved, name)) {
						t.Errorf("%s is not in the opened journal", name)
					}
				}
				at := sec90DirNames(t, path)
				if phase == "missing" && at != nil {
					t.Errorf("a journal was created at the path: %v", at)
				}
				if phase == "replaced" && !slices.Equal(at, before) {
					t.Errorf("the journal at the path changed: %v, then %v", before, at)
				}
			})
		}
	}
}

// SEC-90 slice 3: the family probe of the no-launch and no-history proofs
// opens each family below the workspace it pinned. The workspace is moved
// away after the pin and a trusted copy without the opened workspace's
// record takes its path: the probe must still find the record.
func TestSEC90FamilyProbeBelowPinnedWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("trusted families need root-owned ancestors")
	}
	workspace, journal := sec90Journal(t)
	id := strings.Repeat("1", 32)
	if err := os.WriteFile(filepath.Join(journal, id+".resume-retired.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := retirementHistoryAbsent(workspace, id); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("control: %v", err)
	}
	p, err := openFamilyProbe(workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	sec90MoveAway(t, workspace, true, nil)
	if err := os.Mkdir(filepath.Join(workspace, checkpointJournalName), 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := p.open(checkpointJournalName)
	if err != nil || d == nil {
		t.Fatalf("family below the pinned workspace: %v", err)
	}
	defer d.Close()
	if _, err := lstatJournalAt(d, id+".resume-retired.json"); err != nil {
		t.Errorf("the probe does not see the pinned workspace's record: %v", err)
	}
	if !p.absent("checkpoint-deletions") {
		t.Error("absent entry reported present")
	}
}

// sec90OpenDescriptors counts this process's descriptors.
func sec90OpenDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// SEC-90 slice 3: every journal operation closes the workspace and journal
// descriptors it opens, on success and on refusal. The garbage collector is
// off while descriptors are counted, so an *os.File left to its finalizer
// counts as a leak.
func TestSEC90CheckpointJournalClosesDescriptors(t *testing.T) {
	ctx := context.Background()
	ops := map[string]func(t *testing.T, workspace string) error{
		"open-close": func(t *testing.T, workspace string) error {
			j, err := openCheckpointJournal(workspace)
			if err == nil {
				j.Close()
			}
			return err
		},
		"open-absent": func(t *testing.T, workspace string) error {
			j, err := openCheckpointJournal(filepath.Join(workspace, "absent"))
			if err == nil {
				j.Close()
			}
			return err
		},
		"open-refused": func(t *testing.T, workspace string) error {
			if err := os.Chmod(filepath.Join(workspace, checkpointJournalName), 0o750); err != nil {
				t.Fatal(err)
			}
			_, err := openCheckpointJournal(workspace)
			if e := os.Chmod(filepath.Join(workspace, checkpointJournalName), 0o700); e != nil {
				t.Fatal(e)
			}
			if !errors.Is(err, ErrRecoveryRequired) {
				return fmt.Errorf("refusal: %v", err)
			}
			return nil
		},
		"open-in": func(t *testing.T, workspace string) error {
			root, err := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			defer unix.Close(root)
			j, err := openCheckpointJournalIn(root, workspace)
			if err == nil {
				j.Close()
			}
			return err
		},
		"record": func(t *testing.T, workspace string) error {
			_, err := readCheckpointRecord(workspace, "r.json", true)
			return err
		},
		"absent": func(t *testing.T, workspace string) error {
			return checkpointJournalAbsent(workspace, "missing.json")
		},
		"workspace-entries": func(t *testing.T, workspace string) error {
			if !workspaceEntriesAbsent(workspace, "missing") {
				return errors.New("present")
			}
			return nil
		},
		"methods": func(t *testing.T, workspace string) error {
			j, err := openCheckpointJournal(workspace)
			if err != nil {
				return err
			}
			defer j.Close()
			for _, f := range []func() error{
				func() error { _, e := j.read("r.json", true); return e },
				func() error { _, e := j.cleanupFile("r.json"); return e },
				func() error { return j.lstat("r.json") },
				func() error { _, e := j.names(8); return e },
				j.sync,
				j.ensure,
				func() error { return j.writeColdExact("cold.json", map[string]int{"v": 1}) },
			} {
				if err := f(); err != nil {
					return err
				}
			}
			return nil
		},
		"projection": func(t *testing.T, workspace string) error {
			_, err := readCheckpointAccountingProjectionWith(ctx, workspace, strings.Repeat("a", 64), runtimeprofile.Shape{}, nil)
			if errors.Is(err, ErrRecoveryRequired) {
				// r.json is not a checkpoint record: a refusal is expected.
				return nil
			}
			return err
		},
		"lifecycle-fence": func(t *testing.T, workspace string) error {
			if err := checkpointFence(workspace, false); !errors.Is(err, ErrRecoveryRequired) {
				return fmt.Errorf("fence: %v", err)
			}
			return nil
		},
	}
	for name, run := range ops {
		t.Run(name, func(t *testing.T) {
			workspace, _ := sec90Journal(t)
			if err := run(t, workspace); err != nil {
				t.Fatalf("control: %v", err)
			}
			gc := debug.SetGCPercent(-1)
			before := sec90OpenDescriptors(t)
			for range 20 {
				if err := run(t, workspace); err != nil {
					t.Fatal(err)
				}
			}
			after := sec90OpenDescriptors(t)
			debug.SetGCPercent(gc)
			if after > before {
				t.Errorf("%d descriptors open before 20 calls, %d after", before, after)
			}
		})
	}
	// The product writers replay with the journal held.
	t.Run("transition-dead-terminal", func(t *testing.T) {
		m, e := transitionDeadExecutionFixture(t)
		check := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { return nil }
		if _, err := m.executeTransitionDeadLocked(ctx, e, check, check); err != nil {
			t.Fatal(err)
		}
		gc := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(gc)
		before := sec90OpenDescriptors(t)
		for range 10 {
			if _, err := m.executeTransitionDeadLocked(ctx, e, check, check); err != nil {
				t.Fatal(err)
			}
		}
		if after := sec90OpenDescriptors(t); after > before {
			t.Errorf("%d descriptors before, %d after", before, after)
		}
	})
	t.Run("transition-stop", func(t *testing.T) {
		m, r, _ := transitionExecutionOnDiskFixture(t)
		backend := &transitionTerminalBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}, runtime: r.Runtime}
		m.session = backend
		m.active = r.Status
		stop := strings.Repeat("e", 32)
		if _, err := m.stopCheckpointAuthorizedLocked(ctx, r.Command.Identity.OperationID, r.Command.SHA256(), stop); err != nil {
			t.Fatal(err)
		}
		gc := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(gc)
		before := sec90OpenDescriptors(t)
		for range 10 {
			if _, err := m.stopCheckpointAuthorizedLocked(ctx, r.Command.Identity.OperationID, r.Command.SHA256(), stop); err != nil {
				t.Fatal(err)
			}
		}
		if after := sec90OpenDescriptors(t); after > before {
			t.Errorf("%d descriptors before, %d after", before, after)
		}
	})
	if os.Geteuid() == 0 {
		t.Run("family-probe", func(t *testing.T) {
			workspace, _ := sec90Journal(t)
			id := strings.Repeat("2", 32)
			if err := retirementHistoryAbsent(workspace, id); err != nil {
				t.Fatal(err)
			}
			gc := debug.SetGCPercent(-1)
			defer debug.SetGCPercent(gc)
			before := sec90OpenDescriptors(t)
			for range 20 {
				if err := retirementHistoryAbsent(workspace, id); err != nil {
					t.Fatal(err)
				}
			}
			if after := sec90OpenDescriptors(t); after > before {
				t.Errorf("%d descriptors before, %d after", before, after)
			}
		})
	}
}

// sec90DurableTrace runs f with durableHook recording every completed operation's
// kind and label.
func sec90DurableTrace(t *testing.T, f func() error) ([]string, error) {
	t.Helper()
	var out []string
	if durableHook != nil {
		t.Fatal("hook installed")
	}
	durableHook = func(op durableOp) error {
		if op.Done {
			out = append(out, op.Kind+" "+op.Label)
		}
		return nil
	}
	defer func() { durableHook = nil }()
	err := f()
	return out, err
}

// SEC-90 slice 3: crash consistency is unchanged. Each descriptor
// operation makes the same durable operations, with the same labels and in
// the same order, as the path form it replaced: writeExclusive,
// readJournalMode, readCheckpointCleanupFile, checkpointDirectory and the
// replay of writeColdRecoveryExact.
func TestSEC90CheckpointJournalBarriersMatchPathForms(t *testing.T) {
	value := map[string]string{"v": "x"}
	pairs := []struct {
		name       string
		path, desc func(t *testing.T, workspace string) error
	}{
		{"write", func(t *testing.T, w string) error {
			return writeExclusive(filepath.Join(w, checkpointJournalName), "n.json", value)
		}, func(t *testing.T, w string) error {
			j, err := openCheckpointJournal(w)
			if err != nil {
				return err
			}
			defer j.Close()
			return j.write("n.json", value)
		}},
		{"read", func(t *testing.T, w string) error {
			_, err := readJournalMode(filepath.Join(w, checkpointJournalName, "r.json"), true)
			return err
		}, func(t *testing.T, w string) error {
			_, err := readCheckpointRecord(w, "r.json", true)
			return err
		}},
		{"cleanup-file", func(t *testing.T, w string) error {
			_, err := readCheckpointCleanupFile(filepath.Join(w, checkpointJournalName, "r.json"))
			return err
		}, func(t *testing.T, w string) error {
			j, err := openCheckpointJournal(w)
			if err != nil {
				return err
			}
			defer j.Close()
			_, err = j.cleanupFile("r.json")
			return err
		}},
		{"ensure", func(t *testing.T, w string) error {
			_, err := checkpointDirectory(w, checkpointJournalName)
			return err
		}, func(t *testing.T, w string) error {
			j, err := openCheckpointJournal(w)
			if err != nil {
				return err
			}
			defer j.Close()
			return j.ensure()
		}},
		{"cold-write-and-replay", func(t *testing.T, w string) error {
			if err := writeColdRecoveryExact(filepath.Join(w, checkpointJournalName), "c.json", value); err != nil {
				return err
			}
			return writeColdRecoveryExact(filepath.Join(w, checkpointJournalName), "c.json", value)
		}, func(t *testing.T, w string) error {
			j, err := openCheckpointJournal(w)
			if err != nil {
				return err
			}
			defer j.Close()
			if err = j.writeColdExact("c.json", value); err != nil {
				return err
			}
			return j.writeColdExact("c.json", value)
		}},
		{"ensure-absent-journal", func(t *testing.T, w string) error {
			if err := os.RemoveAll(filepath.Join(w, checkpointJournalName)); err != nil {
				t.Fatal(err)
			}
			_, err := checkpointDirectory(w, checkpointJournalName)
			return err
		}, func(t *testing.T, w string) error {
			if err := os.RemoveAll(filepath.Join(w, checkpointJournalName)); err != nil {
				t.Fatal(err)
			}
			j, err := openCheckpointJournal(w)
			if err != nil {
				return err
			}
			defer j.Close()
			return j.ensure()
		}},
	}
	for _, p := range pairs {
		t.Run(p.name, func(t *testing.T) {
			w1, _ := sec90Journal(t)
			w2, _ := sec90Journal(t)
			want, err := sec90DurableTrace(t, func() error { return p.path(t, w1) })
			if err != nil {
				t.Fatal(err)
			}
			got, err := sec90DurableTrace(t, func() error { return p.desc(t, w2) })
			if err != nil {
				t.Fatal(err)
			}
			if len(want) == 0 || !slices.Equal(got, want) {
				t.Errorf("durable operations\n got %v\nwant %v", got, want)
			}
		})
	}
}

// sec90CheckpointRecord is a race fixture: a workspace whose journal holds
// r.json.
func sec90CheckpointRecord(t *testing.T, read func(workspace string) error, writes bool) hostpathtest.Record {
	workspace, journal := sec90Journal(t)
	return hostpathtest.Record{Root: workspace, Target: filepath.Join(journal, "r.json"), Writes: writes, Refused: func(err error) bool {
		return errors.Is(err, ErrRecoveryRequired) || hostpathtest.KernelRefusal(err)
	}, Read: func() error { return read(workspace) }}
}

// SEC-90 slice 3: the journal's readers and writers race the SEC-82
// ancestor and root exchanges. The record is read and the cold record is
// ensured, replayed and written below the pinned workspace's journal; no
// call may read or write the faithful copy outside the tree.
func TestSEC90AncestorAndRootRacesAgainstCheckpointJournal(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, []hostpathtest.Reader{
		{Name: "checkpoint-record", Build: func(t *testing.T) hostpathtest.Record {
			return sec90CheckpointRecord(t, func(w string) error {
				raw, err := readCheckpointRecord(w, "r.json", true)
				if err == nil && string(raw) != `{"v":"opened"}` {
					return fmt.Errorf("record %q", raw)
				}
				return err
			}, false)
		}},
		{Name: "checkpoint-cleanup-record", Build: func(t *testing.T) hostpathtest.Record {
			return sec90CheckpointRecord(t, func(w string) error {
				j, err := openCheckpointJournal(w)
				if err != nil {
					return err
				}
				defer j.Close()
				_, err = j.cleanupFile("r.json")
				return err
			}, false)
		}},
		{Name: "checkpoint-cold-write", Build: func(t *testing.T) hostpathtest.Record {
			return sec90CheckpointRecord(t, func(w string) error {
				j, err := openCheckpointJournal(w)
				if err != nil {
					return err
				}
				defer j.Close()
				return j.writeColdExact("r.json", json.RawMessage(`{"v":"opened"}`))
			}, true)
		}},
	}, nil)
}

// SEC-90 slice 3: checkpointJournalOpenedHook is a test seam: declared once
// in a product file without a value, and never assigned or addressed by a
// product file.
func TestSEC90CheckpointJournalHookSeamIsOnlyInstalledByTests(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	declared := 0
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ValueSpec:
				for _, id := range n.Names {
					if id.Name == "checkpointJournalOpenedHook" {
						declared++
						if len(n.Values) != 0 {
							t.Errorf("%s: declared with a value", fset.Position(id.Pos()))
						}
					}
				}
			case *ast.AssignStmt:
				for _, lhs := range n.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && id.Name == "checkpointJournalOpenedHook" {
						t.Errorf("%s: a product file assigns the hook", fset.Position(id.Pos()))
					}
				}
			case *ast.UnaryExpr:
				if id, ok := n.X.(*ast.Ident); ok && n.Op == token.AND && id.Name == "checkpointJournalOpenedHook" {
					t.Errorf("%s: a product file takes the hook's address", fset.Position(id.Pos()))
				}
			}
			return true
		})
	}
	if declared != 1 {
		t.Errorf("checkpointJournalOpenedHook is declared %d times, want 1", declared)
	}
}

// verifyTransitionRepairAuthority is verifyTransitionRepairAuthorityIn on
// the journal of p's workspace, for the tests (the product verifies below a
// session's pinned workspace).
func verifyTransitionRepairAuthority(ctx context.Context, p Profile, c TransitionTerminalCommand, publicKey string) error {
	j, err := openCheckpointJournal(p.Workspace)
	if err != nil {
		return err
	}
	defer j.Close()
	return verifyTransitionRepairAuthorityIn(ctx, j, p, c, publicKey)
}

// SEC-90 slice 3: a retirement-family session reads its projection and
// records, and writes its receipt, below the one journal it opened below
// its pinned workspace at preparation. The journal is moved away as soon as
// the preparation opens it, and a copy ("replaced") or nothing ("missing")
// takes its path: the preparation and the disposal must succeed, the
// disposal receipt must be in the opened journal, and the directory at the
// path must be unchanged (a write that re-opens the journal by name lands in
// the copy or fails).
func TestSEC90SessionWritesBelowItsJournal(t *testing.T) {
	for _, phase := range []string{"replaced", "missing"} {
		t.Run(phase, func(t *testing.T) {
			f, c := resumeDisposalFleetFixture(t, false)
			workspace := filepath.Join(f.dir, c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID)
			path := filepath.Join(workspace, checkpointJournalName)
			before := sec90DirNames(t, path)
			// The session's own journal, opened below its pinned workspace
			// (the prelaunch admission reads the projection first).
			moved := sec90OnJournalOpenBy(t, workspace, phase == "replaced", "openCheckpointJournalIn")
			execution := prepareDisposalFixture(t, f, c)
			checkpointJournalOpenedHook = nil
			if _, err := f.disposeCheckpointResume(context.Background(), execution, nil); err != nil {
				t.Fatal("dispose", err)
			}
			id := c.Retirement.Command.Resume.Identity.OperationID
			if !sec90Present(t, filepath.Join(moved, id+".resume-disposed.json")) {
				t.Error("the disposal receipt is not in the session's journal")
			}
			at := sec90DirNames(t, path)
			if phase == "missing" && at != nil {
				t.Errorf("a journal was created at the path: %v", at)
			}
			if phase == "replaced" && !slices.Equal(at, before) {
				t.Errorf("the journal at the path changed: %v, then %v", before, at)
			}
		})
	}
}

// sec90OnStack reports whether a function whose name ends in fn is on the
// calling goroutine's stack.
func sec90OnStack(fn string) bool {
	pc := make([]uintptr, 64)
	frames := runtime.CallersFrames(pc[:runtime.Callers(2, pc)])
	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.Function, "."+fn) {
			return true
		}
		if !more {
			return false
		}
	}
}
