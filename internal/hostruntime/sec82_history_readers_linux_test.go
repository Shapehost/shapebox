//go:build linux

package hostruntime

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// Exercise the actual readers and verify the returned state. A scan that
// silently reports missing history must not count as a typed refusal.
func sec82HistoryReaders() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "paired-snapshots", Build: sec82SnapshotsReader},
		{Name: "snapshot-exports", Build: sec82ExportsReader},
		{Name: "persistent-lineage", Build: sec82RestartReader},
		{Name: "settled-suspend", NeedsRoot: true, Build: sec82SettledReader},
	}
}

func sec82SnapshotsReader(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	dir, err := snapshotDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	r := snapshotTestRecord()
	id := r.Command.SnapshotID
	name := id + ".intent.json"
	if err := snapshotWrite(dir, name, r); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, id), 0700); err != nil {
		t.Fatal(err)
	}
	if err := snapshotWrite(dir, id+".ready.json", r); err != nil {
		t.Fatal(err)
	}
	return hostpathtest.Record{Root: root, Target: filepath.Join(dir, name), Refused: sec65Recovery, Read: func() error {
		got, err := readSnapshots(dir)
		if err == nil && (len(got) != 1 || !got[id].IntentSeen || !got[id].Ready || snapshotHash(got[id].Intent) != snapshotHash(r)) {
			return errors.New("snapshot intent changed")
		}
		return err
	}}
}

func sec82ExportsReader(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	c := exportTestCommand()
	status := ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "preparing"}
	if err := writeExport(root, status); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, snapshotExportDirectory, c.PublicationID+".preparing.json")
	return hostpathtest.Record{Root: root, Target: target, Refused: sec65Recovery, Read: func() error {
		got, err := readExports(root)
		if err == nil && (len(got) != 1 || snapshotHash(got[c.PublicationID]) != snapshotHash(status)) {
			return errors.New("export status changed")
		}
		return err
	}}
}

func sec82RestartReader(t *testing.T) hostpathtest.Record {
	root := hostpathtest.NewRoot(t)
	r := restartTestRecord()
	id := r.Spec.OperationID
	name := id + ".intent.json"
	if err := writeRestartPhase(root, name, r); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "persistent-lineage", name)
	return hostpathtest.Record{Root: root, Target: target, Refused: sec65Recovery, Read: func() error {
		got, err := readRestartLineage(root)
		if err == nil && (len(got.Records) != 1 || !sameRestartRecord(got.Records[id].Record, r) || got.Successors[r.Spec.PreviousOperationID] != id) {
			return errors.New("restart intent changed")
		}
		return err
	}}
}

func sec82SettledReader(t *testing.T) hostpathtest.Record {
	root, intent := sec82SettledHistory(t, hostpathtest.NewRoot(t))
	return hostpathtest.Record{Root: root, Target: intent, Refused: sec65Recovery, Read: func() error {
		return VerifySettledSuspendHistory(t.Context(), root)
	}}
}

// Move the workspace after the first file barrier. Every following read
// and directory barrier must still use the original descriptors, including
// the restart workspace barrier and the settled history projection.
func TestSEC82HistoryBarriersStayOnOpenedDirectories(t *testing.T) {
	for _, r := range sec82HistoryReaders() {
		t.Run(r.Name, func(t *testing.T) {
			if r.NeedsRoot {
				requireRootOwnedNamespace(t)
			}
			fx := r.Build(t)
			dir := filepath.Dir(fx.Target)
			want := []uint64{hjInode(t, dir)}
			switch r.Name {
			case "persistent-lineage":
				want = append([]uint64{hjInode(t, fx.Root)}, want...)
			case "settled-suspend":
				want = append(want, want[0])
			}
			moved := false
			var barriers []uint64
			defer func() { durableHook = nil }()
			durableHook = func(op durableOp) error {
				if !op.Done {
					return nil
				}
				if !moved && op.Kind == "fsync" {
					moved = true
					if err := os.Rename(fx.Root, fx.Root+".held"); err != nil {
						return err
					}
					if err := os.MkdirAll(dir, 0700); err != nil {
						return err
					}
					// Only the replacement holds a foreign family.
					return os.Mkdir(filepath.Join(fx.Root, "checkpoint-collections"), 0700)
				}
				if op.Kind == "dirfsync" {
					var st unix.Stat_t
					if err := unix.Fstat(op.FD, &st); err != nil {
						return err
					}
					barriers = append(barriers, st.Ino)
				}
				return nil
			}
			if err := fx.Read(); err != nil || !moved || !slices.Equal(barriers, want) {
				t.Fatalf("moved=%v barriers=%v want=%v err=%v", moved, barriers, want, err)
			}
		})
	}
}

func TestSEC82HistoryRequiresPrivateJournal(t *testing.T) {
	for _, r := range sec82HistoryReaders() {
		t.Run(r.Name, func(t *testing.T) {
			if r.NeedsRoot {
				requireRootOwnedNamespace(t)
			}
			fx := r.Build(t)
			if err := fx.Read(); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Dir(fx.Target), 0750); err != nil {
				t.Fatal(err)
			}
			if err := fx.Read(); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("journal mode 0750: %v", err)
			}
		})
	}
}

func TestSEC82MissingHistoryStaysEmpty(t *testing.T) {
	root := t.TempDir()
	for _, path := range []string{root, filepath.Join(root, "missing")} {
		if got, err := readSnapshots(filepath.Join(path, snapshotArtifactDirectory)); err != nil || len(got) != 0 {
			t.Fatal("snapshot history", got, err)
		}
		if got, err := readExports(path); err != nil || len(got) != 0 {
			t.Fatal("export history", got, err)
		}
		if got, err := readRestartLineage(path); err != nil || len(got.Records)+len(got.Successors) != 0 {
			t.Fatal("restart history", got, err)
		}
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatal("a reader created missing state", entries, err)
	}
}
