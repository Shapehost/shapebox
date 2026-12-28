//go:build linux

package hostruntime

// SEC-90 slice 5b: the persistent lifecycle journal and the deletion
// receipts act below descriptors. Start, Restart, Inspect, Stop, the stop
// writers (stopLocked, failedCleanStart), the history reader, Delete, the
// retained count, the restart deletion check and the fleet's deletion
// receipt replay pin the workspace once (from the owner lock they hold, or
// by path), check it on its descriptor, open the persistent and
// persistent-deletions journals below it with openat2, check them on their
// descriptors, and list, read, create and fsync below them. The writers
// race in writer mode and the readers in reader mode; each operation is
// checked with the opened directory (or the pinned workspace) moved away
// inside the call (persistentJournalOpenedHook, persistentWorkspaceLockedHook),
// on its descriptor checks, with a descriptor count with the garbage
// collector off, and its durable trace is compared with its path form's
// (sec90_slice5b_path_forms_linux_test.go).
//
// The fixtures hold no retained disks: Delete's disk removal and its
// absence proof (removePersistentOwned, persistentDeletedAbsent) pin the
// workspace again by path, which this slice does not change (they belong
// to the delete family listed as remaining in the SEC-90 row), and with no
// persistent-disks directory they read nothing.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// sec90Life is a persistent manager whose workspace is a hostpathtest root,
// with a stopped start (testID) in its lifecycle journal, a deleted one
// (sec90LifeDeleted) in its deletion journal, and genuine descriptors of
// both journals for planting and collecting records.
type sec90Life struct {
	m         *PersistentManager
	journal   *os.File
	deletions *os.File
	at        time.Time
	n         int
	// pool holds planted victims for deleteNext and stopNext; victim holds
	// the one a lazily planting writer (the races) has pending, by kind
	// (stopped: deleteNext's).
	pool   []string
	victim map[bool]string
}

var (
	sec90LifeDeleted  = sec90ID(9400000)
	sec90LifeDeleteOp = sec90ID(9410000)
	sec90LifeCommand  = "a" + sec90ID(0)[1:] + sec90ID(0)
)

func newSEC90LifeEmpty(t *testing.T) *sec90Life {
	t.Helper()
	p, _ := fixture(t)
	p.Workspace = hostpathtest.NewRoot(t)
	s := &sec90Life{m: &PersistentManager{ctx: context.Background(), p: p}, at: time.Now().UTC().Add(-time.Hour)}
	t.Cleanup(func() {
		if s.journal != nil {
			s.journal.Close()
		}
	})
	return s
}

func newSEC90Life(t *testing.T) *sec90Life {
	t.Helper()
	s := newSEC90LifeEmpty(t)
	s.plant(t, testID, true)
	s.plant(t, sec90LifeDeleted, true)
	if _, err := s.m.Delete(context.Background(), sec90LifeDeleted, sec90LifeCommand, sec90LifeDeleteOp); err != nil {
		t.Fatal(err)
	}
	s.deletions = sec90Genuine(t, s.deletionDir())
	return s
}

func (s *sec90Life) ws() string          { return s.m.p.Workspace }
func (s *sec90Life) dir() string         { return filepath.Join(s.ws(), persistentJournalName) }
func (s *sec90Life) deletionDir() string { return filepath.Join(s.ws(), persistentDeletionFamily) }

// status is the lifecycle record of id: starting, or stopped cleanly.
func (s *sec90Life) status(id string, stopped bool) PersistentStatus {
	r := PersistentStatus{RuntimeProfile: cloneRuntimeProfile(s.m.p.RuntimeProfile), RuntimeProfileSHA256: s.m.p.RuntimeProfileSHA256, Version: 1, Scope: "persistent_linux_runtime", OperationID: id, ProfileSHA256: profileHash(s.m.p), CommandSHA256: sec90LifeCommand, StartedAt: s.at, State: "starting", NetworkMode: persistentNetworkMode(s.m.p)}
	if stopped {
		end := s.at.Add(time.Second)
		r.State = "stopped"
		r.StoppedAt = &end
		r.Evidence.CleanupVerified = true
	}
	return r
}

// plant publishes id's intent (and, when stopped, its stopped record) below
// the genuine lifecycle journal, creating it first if needed.
func (s *sec90Life) plant(t *testing.T, id string, stopped bool) {
	t.Helper()
	if err := s.plantErr(id, stopped); err != nil {
		t.Fatal(err)
	}
}

func (s *sec90Life) plantErr(id string, stopped bool) error {
	if s.journal == nil {
		if err := os.Mkdir(s.dir(), 0o700); err != nil && !os.IsExist(err) {
			return err
		}
		f, err := os.Open(s.dir())
		if err != nil {
			return err
		}
		s.journal = f
	}
	if err := writeExclusiveAt(s.journal, id+".intent.json", s.status(id, false)); err != nil {
		return err
	}
	if stopped {
		return writeExclusiveAt(s.journal, id+".stopped.json", s.status(id, true))
	}
	return nil
}

// prePlant plants k victims for deleteNext (stopped starts) or stopNext
// (running starts) before the test, so a refused call changes nothing.
func (s *sec90Life) prePlant(t *testing.T, k int, stopped bool) {
	t.Helper()
	base := 9440000
	if stopped {
		base = 9420000
	}
	for range k {
		s.n++
		id := sec90ID(base + s.n)
		s.plant(t, id, stopped)
		s.pool = append(s.pool, id)
	}
}

// next is the next victim: the first planted one, else one planted now.
func (s *sec90Life) next(stopped bool) (string, error) {
	if len(s.pool) > 0 {
		return s.pool[0], nil
	}
	if s.victim == nil {
		s.victim = map[bool]string{}
	}
	if s.victim[stopped] == "" {
		s.n++
		base := 9440000
		if stopped {
			base = 9420000
		}
		id := sec90ID(base + s.n)
		if err := s.plantErr(id, stopped); err != nil {
			return "", err
		}
		s.victim[stopped] = id
	}
	return s.victim[stopped], nil
}

// done retires the victim after a successful call.
func (s *sec90Life) done(id string) {
	if len(s.pool) > 0 && s.pool[0] == id {
		s.pool = s.pool[1:]
		return
	}
	for k, v := range s.victim {
		if v == id {
			s.victim[k] = ""
		}
	}
}

// deleteOp is the deletion operation of a victim: fixed per victim, so a
// retry is a replay.
func deleteOp(id string) string { return "d" + id[1:] }

// deleteNext deletes the next victim and returns its ID: a repeatable
// writer.
func (s *sec90Life) deleteNext() (string, error) {
	id, err := s.next(true)
	if err != nil {
		return "", err
	}
	if _, err = s.m.Delete(context.Background(), id, sec90LifeCommand, deleteOp(id)); err == nil {
		s.done(id)
	}
	return id, err
}

// stopNext stops the next victim under the owner lock (stopLocked with a
// fake session): it publishes the stop intent and the stopped record.
func (s *sec90Life) stopNext() (string, error) {
	id, err := s.next(false)
	if err != nil {
		return "", err
	}
	if err = s.stop(id, false); err == nil {
		s.done(id)
	}
	return id, err
}

// stop runs stopLocked (or its path form) on a running id, under the owner
// lock.
func (s *sec90Life) stop(id string, path bool) error {
	lock, err := persistentProfileLock(s.m.p)
	if err != nil {
		return err
	}
	s.m.lock = lock
	s.m.session = &fakePersistent{}
	s.m.active = s.status(id, false)
	s.m.active.State = "running"
	if path {
		err = sec90PathStopLocked(s.m)
	} else {
		err = s.m.stopLocked()
	}
	s.m.session = nil
	s.m.releaseLock()
	return err
}

func (s *sec90Life) startReplay() error {
	r, err := s.m.Start(context.Background(), testID, sec90LifeCommand)
	if err == nil && (r.OperationID != testID || r.State != "stopped" || s.m.session != nil) {
		return fmt.Errorf("start replay %+v", r)
	}
	return err
}

func (s *sec90Life) inspect() error {
	r, err := s.m.Inspect(context.Background(), testID)
	if err == nil && (r.OperationID != testID || r.State != "stopped") {
		return fmt.Errorf("inspect %+v", r)
	}
	return err
}

func (s *sec90Life) stopHistorical() error {
	r, err := s.m.Stop(context.Background(), testID)
	if err == nil && (r.OperationID != testID || r.State != "stopped") {
		return fmt.Errorf("stop %+v", r)
	}
	return err
}

func (s *sec90Life) history() error {
	h, err := s.m.history()
	if err == nil && h[testID].State != "stopped" {
		return fmt.Errorf("history %v", h)
	}
	return err
}

func (s *sec90Life) retained() error {
	h, err := s.m.history()
	if err != nil {
		return err
	}
	n, err := s.m.retainedCount(h)
	if err == nil && n != len(h)-1 {
		return fmt.Errorf("retained %d of %d, want the deleted start freed", n, len(h))
	}
	return err
}

func (s *sec90Life) deleteReplay() error {
	r, err := s.m.Delete(context.Background(), sec90LifeDeleted, sec90LifeCommand, sec90LifeDeleteOp)
	if err == nil && (r.OriginalOperationID != sec90LifeDeleted || r.DeleteOperationID != sec90LifeDeleteOp) {
		return fmt.Errorf("delete replay %+v", r)
	}
	return err
}

// notDeleted is the restart deletion check of a chain that holds the
// deleted start: it must refuse it (ErrProfileConflict).
func (s *sec90Life) notDeleted() error {
	err := restartNotDeleted(s.ws(), testID, sec90LifeDeleted)
	if errors.Is(err, ErrProfileConflict) {
		return nil
	}
	if err == nil {
		err = errors.New("the deleted start passed the restart deletion check")
	}
	return err
}

func (s *sec90Life) receipt() error {
	raw, err := readPersistentDeletionReceipt(s.ws(), sec90LifeDeleted)
	if err != nil {
		return err
	}
	var r DeleteReceipt
	if decode(raw, &r) != nil || !r.Valid() || r.OriginalOperationID != sec90LifeDeleted {
		return ErrRecoveryRequired
	}
	return nil
}

// fleetUsage accounts the deleted start as a fleet route: its receipt
// frees the owner (fleet.go resourceUsage).
func (s *sec90Life) fleetUsage(t *testing.T) func() error {
	t.Helper()
	p := s.m.p
	dir := filepath.Join(t.TempDir(), "fleet")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fp := p
	fp.Workspace = filepath.Dir(dir)
	limits := FleetLimits{UIDBase: 200000, GIDBase: 300000, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 1536}
	f := &PersistentFleet{ctx: context.Background(), p: fp, dir: dir, limits: limits, managers: map[string]*PersistentManager{sec90LifeDeleted: s.m}}
	v := fleetEntry{RuntimeProfile: cloneRuntimeProfile(p.RuntimeProfile), RuntimeProfileSHA256: p.RuntimeProfileSHA256, RuntimeUID: limits.UIDBase, RuntimeGID: limits.GIDBase, Version: 1, Owner: sec90LifeDeleted, OperationID: sec90LifeDeleted, CommandSHA256: sec90LifeCommand, NetworkMode: persistentNetworkMode(p), ProfileSHA256: profileHash(fp)}
	if err := writeExclusive(dir, sec90LifeDeleted+".json", v); err != nil {
		t.Fatal(err)
	}
	return func() error {
		entries, err := f.entries()
		if err != nil {
			return err
		}
		active, retained, err := f.usage(entries)
		if err == nil && (active != 0 || retained != 0) {
			return fmt.Errorf("fleet usage %d active, %d retained: the deletion receipt was not honoured", active, retained)
		}
		return err
	}
}

func sec90Slice5bWriters() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "persistent-delete", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			s := newSEC90Life(t)
			return hostpathtest.Record{Root: s.ws(), Target: filepath.Join(s.deletionDir(), sec90LifeDeleted+".receipt.json"), Refused: sec65Recovery, Writes: true, Read: func() error {
				id, err := s.deleteNext()
				if err == nil {
					sec90Collect(s.deletions, id+".intent.json", id+".receipt.json")
					sec90Collect(s.journal, id+".intent.json", id+".stopped.json")
				}
				return err
			}}
		}},
		{Name: "persistent-stop", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			s := newSEC90Life(t)
			return hostpathtest.Record{Root: s.ws(), Target: filepath.Join(s.dir(), testID+".stopped.json"), Refused: sec65Recovery, Writes: true, Read: func() error {
				id, err := s.stopNext()
				if err == nil {
					sec90Collect(s.journal, id+".intent.json", id+".stop-intent.json", id+".stopped.json")
				}
				return err
			}}
		}},
	}
}

func sec90Slice5bReaders() []hostpathtest.Reader {
	life := func(target func(s *sec90Life) string, read func(s *sec90Life) error) func(t *testing.T) hostpathtest.Record {
		return func(t *testing.T) hostpathtest.Record {
			s := newSEC90Life(t)
			return hostpathtest.Record{Root: s.ws(), Target: target(s), Refused: sec65Recovery, Read: func() error { return read(s) }}
		}
	}
	stopped := func(s *sec90Life) string { return filepath.Join(s.dir(), testID+".stopped.json") }
	receipt := func(s *sec90Life) string { return filepath.Join(s.deletionDir(), sec90LifeDeleted+".receipt.json") }
	return []hostpathtest.Reader{
		{Name: "persistent-start-replay", NeedsRoot: true, Build: life(stopped, (*sec90Life).startReplay)},
		{Name: "persistent-inspect", NeedsRoot: true, Build: life(stopped, (*sec90Life).inspect)},
		{Name: "persistent-stop-historical", NeedsRoot: true, Build: life(stopped, (*sec90Life).stopHistorical)},
		{Name: "persistent-history", NeedsRoot: true, Build: life(stopped, (*sec90Life).history)},
		{Name: "persistent-retained-count", NeedsRoot: true, Build: life(receipt, (*sec90Life).retained)},
		{Name: "persistent-delete-replay", NeedsRoot: true, Build: life(receipt, (*sec90Life).deleteReplay)},
		{Name: "persistent-restart-not-deleted", NeedsRoot: true, Build: life(receipt, (*sec90Life).notDeleted)},
		{Name: "persistent-deletion-receipt", NeedsRoot: true, Build: life(receipt, (*sec90Life).receipt)},
		{Name: "fleet-deletion-receipt", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			s := newSEC90Life(t)
			return hostpathtest.Record{Root: s.ws(), Target: receipt(s), Refused: sec65Recovery, Read: s.fleetUsage(t)}
		}},
	}
}

// No slice 5b writer or reader is a known loser: each pins its workspace
// once and acts below it.
func TestSEC90AncestorAndRootRacesAgainstLifecycleJournalWriters(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice5bWriters(), nil)
}

func TestSEC90AncestorAndRootRacesAgainstLifecycleJournalReaders(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice5bReaders(), nil)
}

// sec90OnLifecycleOpen installs persistentJournalOpenedHook: the first time a
// product call opens the directory named opened, the directory move is
// renamed to move+"-opened" and, when build is set, build makes a new tree
// at move from the moved one. It returns the moved path.
func sec90OnLifecycleOpen(t *testing.T, opened, move string, build func(moved string)) string {
	t.Helper()
	moved := move + "-opened"
	var once sync.Once
	persistentJournalOpenedHook = func(d *os.File) {
		if d.Name() != opened {
			return
		}
		once.Do(func() {
			if err := os.Rename(move, moved); err != nil {
				t.Error(err)
				return
			}
			if build != nil {
				build(moved)
			}
		})
	}
	t.Cleanup(func() { persistentJournalOpenedHook = nil })
	return moved
}

// sec90LifeRecords are the fixture's records, by journal.
var (
	sec90LifeJournal   = []string{testID + ".intent.json", testID + ".stopped.json", sec90LifeDeleted + ".intent.json", sec90LifeDeleted + ".stopped.json"}
	sec90LifeDeletions = []string{sec90LifeDeleted + ".intent.json", sec90LifeDeleted + ".receipt.json"}
)

// sec90LifeGarbage names every record of both journals below the
// workspace, for a copy that garbles them.
func sec90LifeGarbage(t *testing.T, ws string) []string {
	t.Helper()
	var garbage []string
	for _, dir := range []string{persistentJournalName, persistentDeletionFamily} {
		for _, n := range sec90DirNames(t, filepath.Join(ws, dir)) {
			garbage = append(garbage, filepath.Join(dir, n))
		}
	}
	return garbage
}

// SEC-90 slice 5b: every operation acts below the directory it opened. The
// opened journal (or the pinned workspace) is moved away inside the call; a
// copy takes its path ("replaced": its records are not records where a read
// by path would notice) or nothing does ("missing"). The operation must
// succeed, change only the moved tree, leave the tree at the path as it was,
// and make no barrier on it.
func TestSEC90Slice5bActsBelowOpenedDirectory(t *testing.T) {
	type moveCase struct {
		name   string
		phases []string
		// setup returns the operation, the directory whose open moves, the
		// path moved, the names a replacement copy garbles, and a check of
		// the moved tree after the operation.
		setup func(t *testing.T) (run func() error, opened, move string, garbage []string, check func(t *testing.T, moved string))
	}
	both := []string{"replaced", "missing"}
	replaced := []string{"replaced"}
	journalReader := func(name string, read func(s *sec90Life) error) moveCase {
		return moveCase{name, both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Life(t)
			return func() error { return read(s) }, s.dir(), s.dir(), sec90LifeJournal, func(t *testing.T, moved string) { sec90Holds(t, moved, sec90LifeJournal) }
		}}
	}
	deletionReader := func(name string, read func(s *sec90Life) error) moveCase {
		return moveCase{name, both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Life(t)
			return func() error { return read(s) }, s.deletionDir(), s.deletionDir(), sec90LifeDeletions, func(t *testing.T, moved string) { sec90Holds(t, moved, sec90LifeDeletions) }
		}}
	}
	// The workspace moves when it is pinned; the copy at its path holds
	// records that are not records in both journals.
	workspace := func(name string, read func(s *sec90Life) error) moveCase {
		return moveCase{name, replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Life(t)
			return func() error { return read(s) }, s.ws(), s.ws(), sec90LifeGarbage(t, s.ws()), func(t *testing.T, moved string) {
				sec90Holds(t, filepath.Join(moved, persistentJournalName), sec90LifeJournal)
				sec90Holds(t, filepath.Join(moved, persistentDeletionFamily), sec90LifeDeletions)
			}
		}}
	}
	victim := sec90ID(9420001)
	deleted := append(slices.Clone(sec90LifeDeletions), victim+".intent.json", victim+".receipt.json")
	victimJournal := append(slices.Clone(sec90LifeJournal), victim+".intent.json", victim+".stopped.json")
	running := sec90ID(9440001)
	stoppedJournal := append(slices.Clone(sec90LifeJournal), running+".intent.json", running+".stop-intent.json", running+".stopped.json")
	cases := []moveCase{
		journalReader("start-replay", (*sec90Life).startReplay),
		workspace("start-replay-workspace", (*sec90Life).startReplay),
		journalReader("inspect", (*sec90Life).inspect),
		workspace("inspect-workspace", (*sec90Life).inspect),
		journalReader("stop-historical", (*sec90Life).stopHistorical),
		workspace("stop-historical-workspace", (*sec90Life).stopHistorical),
		journalReader("history", (*sec90Life).history),
		workspace("history-workspace", (*sec90Life).history),
		deletionReader("retained-count", (*sec90Life).retained),
		// The retained count pins the workspace itself (the history it is
		// given was read before).
		{"retained-count-workspace", replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Life(t)
			h, err := s.m.history()
			if err != nil {
				t.Fatal(err)
			}
			return func() error {
					n, err := s.m.retainedCount(h)
					if err == nil && n != len(h)-1 {
						err = fmt.Errorf("retained %d of %d", n, len(h))
					}
					return err
				}, s.ws(), s.ws(), sec90LifeGarbage(t, s.ws()), func(t *testing.T, moved string) {
					sec90Holds(t, filepath.Join(moved, persistentDeletionFamily), sec90LifeDeletions)
				}
		}},
		journalReader("delete-replay-history", (*sec90Life).deleteReplay),
		deletionReader("delete-replay", (*sec90Life).deleteReplay),
		workspace("delete-replay-workspace", (*sec90Life).deleteReplay),
		deletionReader("restart-not-deleted", (*sec90Life).notDeleted),
		workspace("restart-not-deleted-workspace", (*sec90Life).notDeleted),
		deletionReader("deletion-receipt", (*sec90Life).receipt),
		workspace("deletion-receipt-workspace", (*sec90Life).receipt),
		{"fleet-deletion-receipt", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Life(t)
			return s.fleetUsage(t), s.deletionDir(), s.deletionDir(), sec90LifeDeletions, func(t *testing.T, moved string) { sec90Holds(t, moved, sec90LifeDeletions) }
		}},
		// Delete publishes its intent and receipt in the deletion journal it
		// opened, and reads the history below the lifecycle journal it
		// opened.
		{"delete-new", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Life(t)
			s.prePlant(t, 1, true)
			return func() error { _, err := s.deleteNext(); return err }, s.deletionDir(), s.deletionDir(), nil, func(t *testing.T, moved string) { sec90Holds(t, moved, deleted) }
		}},
		{"delete-new-history", replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Life(t)
			s.prePlant(t, 1, true)
			return func() error { _, err := s.deleteNext(); return err }, s.dir(), s.dir(), victimJournal, func(t *testing.T, moved string) {
				sec90Holds(t, moved, victimJournal)
				sec90Holds(t, s.deletionDir(), deleted)
			}
		}},
		{"delete-new-workspace", replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Life(t)
			s.prePlant(t, 1, true)
			return func() error { _, err := s.deleteNext(); return err }, s.ws(), s.ws(), sec90LifeGarbage(t, s.ws()), func(t *testing.T, moved string) {
				sec90Holds(t, filepath.Join(moved, persistentDeletionFamily), deleted)
			}
		}},
		// The first delete creates the deletion journal below the workspace
		// it pinned, and makes its entry durable there.
		{"delete-first-workspace", replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90LifeEmpty(t)
			s.plant(t, testID, true)
			return func() error {
					_, err := s.m.Delete(context.Background(), testID, sec90LifeCommand, sec90LifeDeleteOp)
					return err
				}, s.ws(), s.ws(), sec90LifeGarbage(t, s.ws()), func(t *testing.T, moved string) {
					sec90Holds(t, filepath.Join(moved, persistentDeletionFamily), []string{testID + ".intent.json", testID + ".receipt.json"})
				}
		}},
		// The stop publishes its stop intent and stopped record in the
		// lifecycle journal it opened below the locked workspace.
		{"stop", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Life(t)
			s.prePlant(t, 1, false)
			return func() error { _, err := s.stopNext(); return err }, s.dir(), s.dir(), nil, func(t *testing.T, moved string) { sec90Holds(t, moved, stoppedJournal) }
		}},
		{"stop-workspace", replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Life(t)
			s.prePlant(t, 1, false)
			return func() error { _, err := s.stopNext(); return err }, s.ws(), s.ws(), sec90LifeGarbage(t, s.ws()), func(t *testing.T, moved string) {
				sec90Holds(t, filepath.Join(moved, persistentJournalName), stoppedJournal)
			}
		}},
	}
	for _, c := range cases {
		for _, phase := range c.phases {
			t.Run(c.name+"/"+phase, func(t *testing.T) {
				if os.Geteuid() != 0 {
					t.Skip("the journals require root-owned ancestors")
				}
				run, opened, move, garbage, check := c.setup(t)
				var copied map[string]string
				var hooked atomic.Bool
				moved := sec90OnLifecycleOpen(t, opened, move, func(moved string) {
					if phase == "replaced" {
						sec90CopyTree(t, moved, move, garbage...)
						copied = sec90Tree(t, move)
					}
					hooked.Store(true)
				})
				if err := sec90NoBarrierAfter(t, move, &hooked, run); err != nil {
					t.Fatalf("operation: %v", err)
				}
				persistentJournalOpenedHook = nil
				if _, err := os.Lstat(moved); err != nil {
					t.Fatalf("the hook did not move the opened directory: %v", err)
				}
				if got := sec90Tree(t, move); !maps.Equal(got, copied) {
					t.Errorf("the tree at the path changed:\n  was %v\n  now %v", copied, got)
				}
				if check != nil {
					check(t, moved)
				}
			})
		}
	}
}

// SEC-90 slice 5b: failedCleanStart publishes its terminal below the
// journal Start opened and hands it, not one it opens again by path.
func TestSEC90Slice5bFailedCleanStartActsBelowGivenJournal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	s := newSEC90LifeEmpty(t)
	id := sec90ID(9450001)
	s.plant(t, id, false)
	moved := s.dir() + "-moved"
	if err := os.Rename(s.dir(), moved); err != nil {
		t.Fatal(err)
	}
	sec90CopyTree(t, moved, s.dir(), id+".intent.json")
	copied := sec90Tree(t, s.dir())
	failure := errors.New("launch failed")
	var r PersistentStatus
	err := sec90NoBarrierAt(t, s.dir(), func() error {
		var err error
		r, err = s.m.failedCleanStart(s.journal, s.status(id, false), failure)
		if errors.Is(err, failure) && err.Error() == failure.Error() {
			return nil
		}
		return err
	})
	if err != nil || !r.ValidObservation() || r.State != "stopped" {
		t.Fatalf("failedCleanStart: %+v, %v", r, err)
	}
	if got := sec90Tree(t, s.dir()); !maps.Equal(got, copied) {
		t.Errorf("the tree at the path changed:\n  was %v\n  now %v", copied, got)
	}
	sec90Holds(t, moved, []string{id + ".intent.json", id + ".stopped.json"})
}

// sec90Slice5bOps are the slice's operations with the directories they
// check: the workspace they pin and the journal they open.
type sec90Slice5bOp struct {
	name  string
	build func(t *testing.T) (workspace, dir string, run func() error)
}

func sec90Slice5bOps() []sec90Slice5bOp {
	op := func(dir func(s *sec90Life) string, plant int, stopped bool, read func(s *sec90Life) error) func(t *testing.T) (string, string, func() error) {
		return func(t *testing.T) (string, string, func() error) {
			s := newSEC90Life(t)
			s.prePlant(t, plant, stopped)
			return s.ws(), dir(s), func() error { return read(s) }
		}
	}
	journal := (*sec90Life).dir
	deletions := (*sec90Life).deletionDir
	deleteNext := func(s *sec90Life) error { _, err := s.deleteNext(); return err }
	stopNext := func(s *sec90Life) error { _, err := s.stopNext(); return err }
	return []sec90Slice5bOp{
		{"start-replay", op(journal, 0, false, (*sec90Life).startReplay)},
		{"inspect", op(journal, 0, false, (*sec90Life).inspect)},
		{"stop-historical", op(journal, 0, false, (*sec90Life).stopHistorical)},
		{"history", op(journal, 0, false, (*sec90Life).history)},
		{"retained-count", op(deletions, 0, false, (*sec90Life).retained)},
		{"delete", op(deletions, 30, true, deleteNext)},
		{"delete-history", op(journal, 30, true, deleteNext)},
		{"delete-replay", op(deletions, 0, false, (*sec90Life).deleteReplay)},
		{"restart-not-deleted", op(deletions, 0, false, (*sec90Life).notDeleted)},
		{"deletion-receipt", op(deletions, 0, false, (*sec90Life).receipt)},
		{"fleet-deletion-receipt", func(t *testing.T) (string, string, func() error) {
			s := newSEC90Life(t)
			return s.ws(), s.deletionDir(), s.fleetUsage(t)
		}},
		{"stop", op(journal, 30, false, stopNext)},
	}
}

// SEC-90 slice 5b: every operation checks the pinned workspace on its
// descriptor with trusted's rule (root-owned, not group- or other-writable)
// and each journal as its path form checked it (the helper's user, mode
// bits 0700). A refused operation leaves the workspace as it was, and the
// restored tree works again. A setgid journal passes, as it passed the path
// forms' Perm() check.
func TestSEC90Slice5bChecksOnDescriptor(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	type check struct {
		workspace bool
		mode      os.FileMode
		owner     int
	}
	checks := []check{
		{true, 0o720, 0}, {true, 0o702, 0}, {true, 0o700, 1000},
		{false, 0o750, 0}, {false, 0o711, 0}, {false, 0o770, 0}, {false, 0o700, 1000}, {false, 0o700 | os.ModeSetgid, 0},
	}
	for _, op := range sec90Slice5bOps() {
		t.Run(op.name, func(t *testing.T) {
			ws, dir, run := op.build(t)
			if err := run(); err != nil {
				t.Fatal(err)
			}
			for _, c := range checks {
				target := dir
				if c.workspace {
					target = ws
				}
				if err := os.Chown(target, c.owner, c.owner); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(target, c.mode); err != nil {
					t.Fatal(err)
				}
				before := sec90Tree(t, ws)
				err := run()
				after := sec90Tree(t, ws)
				if e := os.Chown(target, 0, 0); e != nil {
					t.Fatal(e)
				}
				if e := os.Chmod(target, 0o700); e != nil {
					t.Fatal(e)
				}
				if c.mode&os.ModeSetgid != 0 {
					if err != nil {
						t.Errorf("%s setgid: %v, the path form accepted it", target, err)
					}
					continue
				}
				if err == nil || !(sec90Typed(err) || errors.Is(err, ErrProfileConflict)) {
					t.Errorf("%s mode %o owner %d: %v, want a typed refusal", target, c.mode, c.owner, err)
				}
				if !maps.Equal(before, after) {
					t.Errorf("%s mode %o owner %d: the refused operation changed the workspace", target, c.mode, c.owner)
				}
				if err := run(); err != nil {
					t.Errorf("%s mode %o owner %d restored: %v", target, c.mode, c.owner, err)
				}
			}
		})
	}
}

// SEC-90 slice 5b: the checks are made on the descriptors, not repeated on
// the path. Right after the workspace is pinned (or the journal opened) it
// is moved away and made group-writable (group-readable), and a copy that
// passes every check takes its path: the operation refuses, and neither
// tree changes.
func TestSEC90Slice5bChecksPinnedDirectories(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, op := range sec90Slice5bOps() {
		for _, which := range []string{"workspace", "journal"} {
			t.Run(op.name+"/"+which, func(t *testing.T) {
				ws, dir, run := op.build(t)
				if err := run(); err != nil {
					t.Fatal(err)
				}
				target := dir
				mode := os.FileMode(0o750)
				if which == "workspace" {
					target, mode = ws, 0o720
				}
				var copied map[string]string
				moved := sec90OnLifecycleOpen(t, target, target, func(moved string) {
					sec90CopyTree(t, moved, target)
					copied = sec90Tree(t, target)
					if err := os.Chmod(moved, mode); err != nil {
						t.Error(err)
					}
				})
				t.Cleanup(func() { os.Chmod(moved, 0o700) })
				was := sec90Tree(t, target)
				err := run()
				persistentJournalOpenedHook = nil
				if err == nil || !sec90Typed(err) {
					t.Fatalf("an operation below a refused pinned %s: %v", which, err)
				}
				if got := sec90Tree(t, target); !maps.Equal(got, copied) {
					t.Errorf("the copy at the path changed:\n  was %v\n  now %v", copied, got)
				}
				if got := sec90Tree(t, moved); !maps.Equal(got, was) {
					t.Errorf("the pinned %s changed:\n  was %v\n  now %v", which, was, got)
				}
			})
		}
	}
}

// sec90LockedMove installs persistentWorkspaceLockedHook: the first time an
// operation reaches the seam between its owner lock and its pin, the
// workspace is moved away and a copy whose journals hold records that are
// not records takes its path. It returns the moved path and the copy (nil
// until the seam was reached).
func sec90LockedMove(t *testing.T, ws string) (string, *map[string]string) {
	t.Helper()
	moved := ws + "-locked"
	copied := new(map[string]string)
	persistentWorkspaceLockedHook = func() {
		if *copied != nil {
			return
		}
		if err := os.Rename(ws, moved); err != nil {
			t.Error(err)
			return
		}
		sec90CopyTree(t, moved, ws, sec90LifeGarbage(t, moved)...)
		*copied = sec90Tree(t, ws)
	}
	t.Cleanup(func() { persistentWorkspaceLockedHook = nil })
	return moved, copied
}

// SEC-90 slice 5b: the operations that hold the owner lock act below the
// workspace they locked, not one they open again by path. The locked
// workspace is moved away between the lock and the pin
// (persistentWorkspaceLockedHook) and a copy with records that are not
// records takes its path: the call must succeed below the moved journals,
// leave the copy as it was and make no barrier on it.
func TestSEC90Slice5bActsBelowLockedWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	victim, running := sec90ID(9420001), sec90ID(9440001)
	for _, c := range []struct {
		name               string
		plant              int
		stopped            bool
		call               func(s *sec90Life) error
		journal, deletions []string
	}{
		{"start-replay", 0, false, (*sec90Life).startReplay, nil, nil},
		{"inspect", 0, false, (*sec90Life).inspect, nil, nil},
		{"stop-historical", 0, false, (*sec90Life).stopHistorical, nil, nil},
		{"delete-replay", 0, false, (*sec90Life).deleteReplay, nil, nil},
		{"delete", 1, true, func(s *sec90Life) error { _, err := s.deleteNext(); return err }, []string{victim + ".intent.json", victim + ".stopped.json"}, []string{victim + ".intent.json", victim + ".receipt.json"}},
		{"stop", 1, false, func(s *sec90Life) error { _, err := s.stopNext(); return err }, []string{running + ".intent.json", running + ".stop-intent.json", running + ".stopped.json"}, nil},
		// A manager that owns a running start answers for another start
		// below the workspace its owner lock holds (historicalLocked).
		{"historical-locked", 1, false, func(s *sec90Life) error {
			lock, err := persistentProfileLock(s.m.p)
			if err != nil {
				return err
			}
			s.m.lock, s.m.session = lock, &fakePersistent{}
			s.m.active = s.status(running, false)
			defer func() { s.m.session = nil; s.m.releaseLock() }()
			return s.inspect()
		}, []string{running + ".intent.json"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSEC90Life(t)
			s.prePlant(t, c.plant, c.stopped)
			ws := s.ws()
			moved, copied := sec90LockedMove(t, ws)
			if err := sec90NoBarrierAt(t, ws, func() error { return c.call(s) }); err != nil {
				t.Fatal(err)
			}
			if *copied == nil {
				t.Fatal("the call did not reach the seam between its lock and its pin")
			}
			if got := sec90Tree(t, ws); !maps.Equal(got, *copied) {
				t.Errorf("the copy at the path changed:\n  was %v\n  now %v", *copied, got)
			}
			sec90Holds(t, filepath.Join(moved, persistentJournalName), append(slices.Clone(sec90LifeJournal), c.journal...))
			sec90Holds(t, filepath.Join(moved, persistentDeletionFamily), append(slices.Clone(sec90LifeDeletions), c.deletions...))
		})
	}
}

// SEC-90 slice 5b: Start and Restart read the journals below the workspace
// they locked. Neither launches on the test host: Start of a new operation
// stops at the profile validation after its history (the fixture has no
// artifacts; the admission after it needs an XFS workspace), Restart at the
// deletion check. The locked workspace is moved away between the lock and
// the pin and a copy whose journals hold records that are not records takes
// its path: the path forms would refuse on the copy (ErrRecoveryRequired).
func TestSEC90Slice5bStartAndRestartReadBelowLockedWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	t.Run("start", func(t *testing.T) {
		s := newSEC90Life(t)
		ws := s.ws()
		moved, copied := sec90LockedMove(t, ws)
		var names []string
		var mu sync.Mutex
		persistentJournalOpenedHook = func(d *os.File) {
			mu.Lock()
			names = append(names, filepath.Base(d.Name()))
			mu.Unlock()
		}
		t.Cleanup(func() { persistentJournalOpenedHook = nil })
		err := sec90NoBarrierAt(t, ws, func() error {
			_, err := s.m.Start(context.Background(), sec90ID(9460001), sec90LifeCommand)
			return err
		})
		persistentJournalOpenedHook = nil
		if *copied == nil {
			t.Fatal("Start did not reach the seam between its lock and its pin")
		}
		if err == nil || errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("Start: %v, want the refusal after its history was read", err)
		}
		if !slices.Contains(names, persistentJournalName) {
			t.Fatalf("Start opened %v, want the lifecycle journal", names)
		}
		if got := sec90Tree(t, ws); !maps.Equal(got, *copied) {
			t.Errorf("the copy at the path changed:\n  was %v\n  now %v", *copied, got)
		}
		sec90Holds(t, filepath.Join(moved, persistentJournalName), sec90LifeJournal)
	})
	t.Run("restart", func(t *testing.T) {
		m, r := restartFixture(t)
		ws := m.p.Workspace
		// A deletion intent of the new boot: the restart deletion check
		// must find it below the locked workspace.
		del := filepath.Join(ws, persistentDeletionFamily)
		if err := os.Mkdir(del, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := writeExclusive(del, r.Spec.OperationID+".intent.json", DeleteReceipt{Version: 1}); err != nil {
			t.Fatal(err)
		}
		moved, copied := sec90LockedMove(t, ws)
		// The copy at the path has no deletion record at all: a check by
		// path would let the restart through.
		move := persistentWorkspaceLockedHook
		persistentWorkspaceLockedHook = func() {
			if *copied != nil {
				return
			}
			move()
			if err := os.RemoveAll(filepath.Join(ws, persistentDeletionFamily)); err != nil {
				t.Error(err)
			}
			*copied = sec90Tree(t, ws)
		}
		// The restart lineage is read (and fsynced) by path: that family is
		// not this slice's; no barrier may touch the journals at the path.
		err := sec90NoBarrierBelow(t, []string{filepath.Join(ws, persistentJournalName), filepath.Join(ws, persistentDeletionFamily)}, func() error {
			_, err := m.Restart(context.Background(), r.Spec)
			return err
		})
		if *copied == nil {
			t.Fatal("Restart did not reach the seam between its lock and its pin")
		}
		if !errors.Is(err, ErrProfileConflict) {
			t.Fatalf("Restart: %v, want the deletion check's ErrProfileConflict", err)
		}
		if got := sec90Tree(t, ws); !maps.Equal(got, *copied) {
			t.Errorf("the copy at the path changed:\n  was %v\n  now %v", *copied, got)
		}
		sec90Holds(t, filepath.Join(moved, persistentDeletionFamily), []string{r.Spec.OperationID + ".intent.json"})
	})
}

// SEC-90 slice 5b (review): the fleet's legacy check reads the history and
// the deletion journal below the workspace whose owner lock its caller holds
// (acquireRuntime, OpenRetainedRecoveryFleet), pinned once. The locked
// workspace is moved away between the lock and the pin and a copy whose
// records are not records takes its path: a read by path would refuse
// (ErrRecoveryRequired); the check must pass below the moved journals.
// Without a lock (NewPersistentFleet) it reads the copy at the path and
// refuses.
func TestSEC90Slice5bFleetLegacyClearReadsBelowLockedWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	s := newSEC90Life(t)
	if _, err := s.m.Delete(context.Background(), testID, sec90LifeCommand, deleteOp(testID)); err != nil {
		t.Fatal(err)
	}
	if err := fleetLegacyClear(s.m.p, nil); err != nil {
		t.Fatalf("a fully deleted workspace refused: %v", err)
	}
	ws := s.ws()
	lock, err := persistentProfileLock(s.m.p)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	moved, copied := sec90LockedMove(t, ws)
	if err := sec90NoBarrierAt(t, ws, func() error { return fleetLegacyClear(s.m.p, lock) }); err != nil {
		t.Fatalf("legacy check below the locked workspace: %v", err)
	}
	if *copied == nil {
		t.Fatal("the legacy check did not reach the seam between its lock and its pin")
	}
	if got := sec90Tree(t, ws); !maps.Equal(got, *copied) {
		t.Errorf("the copy at the path changed:\n  was %v\n  now %v", *copied, got)
	}
	sec90Holds(t, filepath.Join(moved, persistentDeletionFamily), append(slices.Clone(sec90LifeDeletions), testID+".intent.json", testID+".receipt.json"))
	if err := fleetLegacyClear(s.m.p, nil); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("legacy check by path on the copy: %v, want ErrRecoveryRequired", err)
	}
}

// sec90NoBarrierBelow is sec90NoBarrierAt for several paths.
func sec90NoBarrierBelow(t *testing.T, paths []string, run func() error) error {
	t.Helper()
	var mu sync.Mutex
	var bad []string
	durableHook = func(op durableOp) error {
		if !op.Done || op.FD < 0 {
			return nil
		}
		target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", op.FD))
		for _, path := range paths {
			if err == nil && (target == path || len(target) > len(path) && target[:len(path)+1] == path+"/") {
				mu.Lock()
				bad = append(bad, op.Kind+" "+op.Label+" on "+target)
				mu.Unlock()
			}
		}
		return nil
	}
	err := run()
	durableHook = nil
	if len(bad) != 0 {
		t.Errorf("barriers at the path: %v", bad)
	}
	return err
}

// SEC-90 slice 5b: ensurePersistentJournal (Start's journal after its
// mkdirat) keeps the journal Start's history was read from only while it
// is still the entry at its name; a journal it did not hold is opened and
// checked, and created first when missing.
func TestSEC90Slice5bEnsureChecksHeldJournal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	s := newSEC90LifeEmpty(t)
	root, err := pinPersistentWorkspace(nil, s.ws())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	created, err := ensurePersistentJournal(root, persistentJournalName, nil)
	if err != nil {
		t.Fatalf("missing journal: %v", err)
	}
	defer created.Close()
	if st, err := os.Lstat(s.dir()); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		t.Fatalf("created journal: %v, %v", st, err)
	}
	if got, err := ensurePersistentJournal(root, persistentJournalName, created); err != nil || got != created {
		t.Fatalf("held journal still at its name: %v, %v", got, err)
	}
	opened, err := ensurePersistentJournal(root, persistentJournalName, nil)
	if err != nil {
		t.Fatalf("existing journal: %v", err)
	}
	opened.Close()
	// The held journal moved away and another took its name.
	if err := os.Rename(s.dir(), s.dir()+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ensurePersistentJournal(root, persistentJournalName, created); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("held journal replaced at its name: %v, want ErrRecoveryRequired", err)
	}
}

// SEC-90 slice 5b: the lock-to-pin seam and the journal seam are test-only.
func TestSEC90PersistentWorkspaceLockedHookSeamIsOnlyInstalledByTests(t *testing.T) {
	sec90HookSeamOnlyInTests(t, "persistentWorkspaceLockedHook")
}

func TestSEC90PersistentJournalHookSeamIsOnlyInstalledByTests(t *testing.T) {
	sec90HookSeamOnlyInTests(t, "persistentJournalOpenedHook")
}

// SEC-90 slice 5b: the readers keep their answers at the edges, each pinned
// against its path form. A missing workspace has no history, no deletion
// and no receipt; an empty lifecycle journal holds no history (and fails an
// owned session); a journal that is a symlink or a file is
// ErrRecoveryRequired, as the path forms' lstat check answered; a stop
// without a journal still stops its session and returns the not-found
// error. Two answers change, deliberately: the fleet's receipt replay
// followed a deletion journal that is a symlink (and failed with the
// kernel's error on a file), and every reader followed a workspace that is
// a symlink (which profile validation refuses); both are now
// ErrRecoveryRequired.
func TestSEC90Slice5bReaderEdges(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	t.Run("missing-workspace", func(t *testing.T) {
		for _, path := range []bool{false, true} {
			s := newSEC90LifeEmpty(t)
			s.m.p.Workspace = filepath.Join(s.ws(), "absent")
			var h map[string]PersistentStatus
			var n int
			var err error
			if path {
				h, err = sec90PathHistoryForRecovery(s.m, "")
			} else {
				h, err = s.m.history()
			}
			if err != nil || len(h) != 0 {
				t.Errorf("path %v: history %v, %v, want none", path, h, err)
			}
			if path {
				n, err = sec90PathRetainedCount(s.m, h)
			} else {
				n, err = s.m.retainedCount(h)
			}
			if err != nil || n != 0 {
				t.Errorf("path %v: retained %d, %v", path, n, err)
			}
			if path {
				err = sec90PathRestartNotDeleted(s.ws(), testID)
			} else {
				err = restartNotDeleted(s.ws(), testID)
			}
			if err != nil {
				t.Errorf("path %v: restart deletion check %v", path, err)
			}
			if path {
				_, err = sec90PathReadDeletionReceipt(s.ws(), testID)
			} else {
				_, err = readPersistentDeletionReceipt(s.ws(), testID)
			}
			if !os.IsNotExist(err) {
				t.Errorf("path %v: receipt %v, want not found", path, err)
			}
		}
	})
	t.Run("not-deleted", func(t *testing.T) {
		s := newSEC90Life(t)
		if err := restartNotDeleted(s.ws(), testID); err != nil {
			t.Errorf("restart deletion check of a start that is not deleted: %v", err)
		}
		if err := sec90PathRestartNotDeleted(s.ws(), testID); err != nil {
			t.Errorf("path form: %v", err)
		}
		for _, suffix := range []string{".intent.json", ".receipt.json"} {
			s := newSEC90Life(t)
			if err := os.Remove(filepath.Join(s.deletionDir(), sec90LifeDeleted+suffix)); err != nil {
				t.Fatal(err)
			}
			if err := restartNotDeleted(s.ws(), sec90LifeDeleted); !errors.Is(err, ErrProfileConflict) {
				t.Errorf("only the other record (%s removed): %v", suffix, err)
			}
		}
	})
	t.Run("missing-deletion-journal", func(t *testing.T) {
		for _, path := range []bool{false, true} {
			s := newSEC90LifeEmpty(t)
			s.plant(t, testID, true)
			h, err := s.m.history()
			if err != nil {
				t.Fatal(err)
			}
			var n int
			if path {
				n, err = sec90PathRetainedCount(s.m, h)
			} else {
				n, err = s.m.retainedCount(h)
			}
			if err != nil || n != 1 {
				t.Errorf("path %v: retained %d, %v", path, n, err)
			}
			if path {
				_, err = sec90PathReadDeletionReceipt(s.ws(), testID)
			} else {
				_, err = readPersistentDeletionReceipt(s.ws(), testID)
			}
			if !os.IsNotExist(err) {
				t.Errorf("path %v: receipt %v, want not found", path, err)
			}
		}
	})
	t.Run("empty-journal", func(t *testing.T) {
		for _, path := range []bool{false, true} {
			s := newSEC90LifeEmpty(t)
			if err := os.Mkdir(s.dir(), 0o700); err != nil {
				t.Fatal(err)
			}
			history := s.m.history
			if path {
				history = func() (map[string]PersistentStatus, error) { return sec90PathHistoryForRecovery(s.m, "") }
			}
			if h, err := history(); err != nil || len(h) != 0 {
				t.Errorf("path %v: %v, %v", path, h, err)
			}
			s.m.session = &fakePersistent{}
			if _, err := history(); !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("path %v: an owned session with an empty journal: %v", path, err)
			}
			s.m.session = nil
		}
	})
	swap := map[string]func(t *testing.T, dir string){
		"symlink": func(t *testing.T, dir string) {
			if err := os.Rename(dir, dir+"-real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Base(dir)+"-real", dir); err != nil {
				t.Fatal(err)
			}
		},
		"file": func(t *testing.T, dir string) {
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dir, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for kind, plant := range swap {
		t.Run("journal-"+kind, func(t *testing.T) {
			s := newSEC90Life(t)
			plant(t, s.dir())
			if _, err := s.m.history(); !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("history: %v, want ErrRecoveryRequired", err)
			}
			if _, err := sec90PathHistoryForRecovery(s.m, ""); !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("path history: %v, want ErrRecoveryRequired", err)
			}
		})
		t.Run("deletions-"+kind, func(t *testing.T) {
			s := newSEC90Life(t)
			plant(t, s.deletionDir())
			h, err := s.m.history()
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []bool{false, true} {
				var err error
				if path {
					_, err = sec90PathRetainedCount(s.m, h)
				} else {
					_, err = s.m.retainedCount(h)
				}
				if !errors.Is(err, ErrRecoveryRequired) {
					t.Errorf("path %v: retained count %v, want ErrRecoveryRequired", path, err)
				}
				if path {
					err = sec90PathRestartNotDeleted(s.ws(), testID)
				} else {
					err = restartNotDeleted(s.ws(), testID)
				}
				if !errors.Is(err, ErrRecoveryRequired) {
					t.Errorf("path %v: restart deletion check %v, want ErrRecoveryRequired", path, err)
				}
			}
			if _, err := readPersistentDeletionReceipt(s.ws(), sec90LifeDeleted); !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("receipt: %v, want ErrRecoveryRequired", err)
			}
		})
	}
	t.Run("workspace-symlink", func(t *testing.T) {
		s := newSEC90Life(t)
		link := s.ws() + "-link"
		if err := os.Symlink(s.ws(), link); err != nil {
			t.Fatal(err)
		}
		s.m.p.Workspace = link
		if _, err := s.m.history(); !errors.Is(err, ErrRecoveryRequired) {
			t.Errorf("history: %v, want ErrRecoveryRequired", err)
		}
		if err := restartNotDeleted(link, testID); !errors.Is(err, ErrRecoveryRequired) {
			t.Errorf("restart deletion check: %v, want ErrRecoveryRequired", err)
		}
		if _, err := readPersistentDeletionReceipt(link, sec90LifeDeleted); !errors.Is(err, ErrRecoveryRequired) {
			t.Errorf("receipt: %v, want ErrRecoveryRequired", err)
		}
	})
	t.Run("stop-without-journal", func(t *testing.T) {
		for _, path := range []bool{false, true} {
			s := newSEC90LifeEmpty(t)
			backend := &fakePersistent{}
			s.m.session = backend
			s.m.active = s.status(testID, false)
			var err error
			if path {
				err = sec90PathStopLocked(s.m)
			} else {
				err = s.m.stopLocked()
			}
			if !os.IsNotExist(err) || backend.stops != 1 || s.m.session != nil {
				t.Errorf("path %v: %v, %d stops", path, err, backend.stops)
			}
		}
	})
}

// SEC-90 slice 5b: the listings are bounded as before: the lifecycle
// journal reads 4096 entries and refuses 4097, the deletion journal reads
// 2048 and refuses 2049.
func TestSEC90Slice5bListingBound(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	s := newSEC90LifeEmpty(t)
	if err := os.Mkdir(s.dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(dir, name string, v any) {
		raw, err := json.Marshal(v)
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, name), raw, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := range persistentJournalEntries / 2 {
		id := sec90ID(9500000 + i)
		write(s.dir(), id+".intent.json", s.status(id, false))
		write(s.dir(), id+".stopped.json", s.status(id, true))
	}
	h, err := s.m.history()
	if err != nil || len(h) != persistentJournalEntries/2 {
		t.Fatalf("%d entries: %d, %v", persistentJournalEntries, len(h), err)
	}
	if err := os.Mkdir(s.deletionDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range persistentDeletionEntries / 2 {
		id := sec90ID(9500000 + i)
		r := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: id, CommandSHA256: sec90LifeCommand, DeleteOperationID: deleteOp(id), ProfileSHA256: profileHash(s.m.p), DeletedAt: s.at, RuntimeStopped: true, DisksRemoved: true}
		write(s.deletionDir(), id+".intent.json", r)
		write(s.deletionDir(), id+".receipt.json", r)
	}
	if n, err := s.m.retainedCount(h); err != nil || n != persistentJournalEntries/2-persistentDeletionEntries/2 {
		t.Fatalf("%d deletion entries: %d, %v", persistentDeletionEntries, n, err)
	}
	write(s.deletionDir(), "zz", nil)
	if _, err := s.m.retainedCount(h); !errors.Is(err, ErrRecoveryRequired) {
		t.Errorf("%d deletion entries: %v", persistentDeletionEntries+1, err)
	}
	write(s.dir(), "zz", nil)
	if _, err := s.m.history(); !errors.Is(err, ErrRecoveryRequired) {
		t.Errorf("%d entries: %v", persistentJournalEntries+1, err)
	}
}

// SEC-90 slice 5b: every operation closes the descriptors it opens. The
// garbage collector is off while descriptors are counted, so an *os.File
// left to its finalizer counts as a leak.
func TestSEC90Slice5bClosesDescriptors(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	open := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	count := func(t *testing.T, call func() error, refused bool) {
		t.Helper()
		gc := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(gc)
		before := open()
		for range 20 {
			if err := call(); (err != nil) != refused {
				t.Fatalf("call: %v (refusal expected: %v)", err, refused)
			}
		}
		if after := open(); after > before {
			t.Errorf("%d descriptors open before 20 calls, %d after", before, after)
		}
	}
	for _, op := range sec90Slice5bOps() {
		t.Run(op.name, func(t *testing.T) {
			_, _, run := op.build(t)
			if err := run(); err != nil {
				t.Fatal(err)
			}
			count(t, run, false)
		})
		for _, which := range []string{"journal", "workspace"} {
			t.Run(op.name+"/refused-"+which, func(t *testing.T) {
				ws, dir, run := op.build(t)
				if err := run(); err != nil {
					t.Fatal(err)
				}
				target, mode := dir, os.FileMode(0o750)
				if which == "workspace" {
					target, mode = ws, 0o720
				}
				if err := os.Chmod(target, mode); err != nil {
					t.Fatal(err)
				}
				defer os.Chmod(target, 0o700)
				count(t, run, true)
			})
		}
	}
	// The first delete creates the deletion journal and opens it: each call
	// gets a workspace without one.
	t.Run("delete-first", func(t *testing.T) {
		var lives []*sec90Life
		for range 21 {
			s := newSEC90LifeEmpty(t)
			s.plant(t, testID, true)
			lives = append(lives, s)
		}
		if _, err := lives[20].m.Delete(context.Background(), testID, sec90LifeCommand, sec90LifeDeleteOp); err != nil {
			t.Fatal(err)
		}
		n := 0
		count(t, func() error {
			_, err := lives[n].m.Delete(context.Background(), testID, sec90LifeCommand, sec90LifeDeleteOp)
			n++
			return err
		}, false)
	})
	// A stop that cannot open its journal stops the session and closes
	// what it opened.
	t.Run("stop/refused-missing-journal", func(t *testing.T) {
		s := newSEC90LifeEmpty(t)
		count(t, func() error {
			s.m.session = &fakePersistent{}
			s.m.active = s.status(testID, false)
			return s.m.stopLocked()
		}, true)
	})
}

// SEC-90 slice 5b: crash consistency is unchanged. Each operation and its
// path form (the base's code, sec90_slice5b_path_forms_linux_test.go) run on
// identical fixtures; their durable traces (every create, write, fsync,
// directory fsync and unlink, the directory each acts on, and the tree when
// it runs) must be equal.
func TestSEC90Slice5bBarriersMatchPathForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	ctx := context.Background()
	deleteWith := func(s *sec90Life, id, op string, path bool) error {
		var err error
		if path {
			_, err = sec90PathDeleteLocked(s.m, ctx, id, sec90LifeCommand, op, false)
		} else {
			_, err = s.m.Delete(ctx, id, sec90LifeCommand, op)
		}
		return err
	}
	rows := []struct {
		name string
		run  func(t *testing.T, path bool) (string, func() error)
	}{
		{"delete-first", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90LifeEmpty(t)
			s.plant(t, testID, true)
			return s.ws(), func() error { return deleteWith(s, testID, sec90LifeDeleteOp, path) }
		}},
		{"delete-next", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Life(t)
			id := sec90ID(9420001)
			s.plant(t, id, true)
			return s.ws(), func() error { return deleteWith(s, id, deleteOp(id), path) }
		}},
		{"delete-replay", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Life(t)
			return s.ws(), func() error { return deleteWith(s, sec90LifeDeleted, sec90LifeDeleteOp, path) }
		}},
		// An intent whose receipt is missing: the delete resumes.
		{"delete-resume", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Life(t)
			if err := os.Remove(filepath.Join(s.deletionDir(), sec90LifeDeleted+".receipt.json")); err != nil {
				t.Fatal(err)
			}
			return s.ws(), func() error { return deleteWith(s, sec90LifeDeleted, sec90LifeDeleteOp, path) }
		}},
		{"stop", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Life(t)
			id := sec90ID(9440001)
			s.plant(t, id, false)
			return s.ws(), func() error { return s.stop(id, path) }
		}},
		// A stop intent left by an earlier stop is not written again.
		{"stop-replay", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Life(t)
			id := sec90ID(9440001)
			s.plant(t, id, false)
			if err := writeExclusiveAt(s.journal, id+".stop-intent.json", s.status(id, false)); err != nil {
				t.Fatal(err)
			}
			return s.ws(), func() error { return s.stop(id, path) }
		}},
		{"failed-clean-start", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Life(t)
			id := sec90ID(9450001)
			s.plant(t, id, false)
			failure := errors.New("launch failed")
			return s.ws(), func() error {
				var err error
				if path {
					_, err = sec90PathFailedCleanStart(s.m, s.status(id, false), failure)
				} else {
					_, err = s.m.failedCleanStart(s.journal, s.status(id, false), failure)
				}
				if errors.Is(err, failure) && err.Error() == failure.Error() {
					return nil
				}
				return err
			}
		}},
		{"deletion-receipt", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Life(t)
			return s.ws(), func() error {
				var err error
				if path {
					_, err = sec90PathReadDeletionReceipt(s.ws(), sec90LifeDeleted)
				} else {
					_, err = readPersistentDeletionReceipt(s.ws(), sec90LifeDeleted)
				}
				return err
			}
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			var traces [2][]sec90TraceOp
			for i, path := range []bool{false, true} {
				ws, run := row.run(t, path)
				traces[i] = sec90Slice4Trace(t, ws, run)
			}
			if len(traces[0]) == 0 {
				t.Fatal("no durable operation")
			}
			if !slices.Equal(traces[0], traces[1]) {
				t.Errorf("the durable trace differs from the path form's:\n  product %+v\n  path    %+v", traces[0], traces[1])
			}
		})
	}
	// The readers make no durable operation, as before.
	for _, c := range []struct {
		name       string
		read, path func(s *sec90Life) error
	}{
		{"history", (*sec90Life).history, func(s *sec90Life) error { _, err := sec90PathHistoryForRecovery(s.m, ""); return err }},
		{"retained-count", (*sec90Life).retained, func(s *sec90Life) error {
			h, err := sec90PathHistoryForRecovery(s.m, "")
			if err == nil {
				_, err = sec90PathRetainedCount(s.m, h)
			}
			return err
		}},
		{"restart-not-deleted", (*sec90Life).notDeleted, func(s *sec90Life) error {
			if err := sec90PathRestartNotDeleted(s.ws(), testID, sec90LifeDeleted); !errors.Is(err, ErrProfileConflict) {
				return fmt.Errorf("path form: %v", err)
			}
			return nil
		}},
		{"start-replay", (*sec90Life).startReplay, func(s *sec90Life) error {
			_, err := sec90PathStart(s.m, context.Background(), testID, sec90LifeCommand)
			return err
		}},
		{"inspect", (*sec90Life).inspect, func(s *sec90Life) error { _, err := sec90PathInspect(s.m, context.Background(), testID); return err }},
		{"stop-historical", (*sec90Life).stopHistorical, func(s *sec90Life) error { _, err := sec90PathStop(s.m, context.Background(), testID); return err }},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, path := range []bool{false, true} {
				s := newSEC90Life(t)
				read := c.read
				if path {
					read = c.path
				}
				if trace := sec90Slice4Trace(t, s.ws(), func() error { return read(s) }); len(trace) != 0 {
					t.Errorf("path %v: made durable operations %+v", path, trace)
				}
			}
		})
	}
	// The deletion journal's first publication, exactly: the workspace
	// entry twice (after the mkdir and after the check), the intent and its
	// barrier, the intent's directory barrier before any destructive step,
	// then the receipt.
	t.Run("delete-first-exact", func(t *testing.T) {
		s := newSEC90LifeEmpty(t)
		s.plant(t, testID, true)
		trace := sec90Slice4Trace(t, s.ws(), func() error { return deleteWith(s, testID, sec90LifeDeleteOp, false) })
		var got []string
		for _, op := range trace {
			got = append(got, op.kind+" "+op.label+" "+op.at)
		}
		in, rc := testID+".intent.json", testID+".receipt.json"
		ws := filepath.Base(s.ws())
		d := persistentDeletionFamily
		want := []string{"dirfsync dir:" + ws + " .", "dirfsync dir:" + ws + " .", "create exclusive:" + in + " ", "write exclusive:" + in + " " + d + "/" + in, "fsync exclusive:" + in + " " + d + "/" + in, "dirfsync dir:" + d + " " + d, "dirfsync dir:" + d + " " + d, "create exclusive:" + rc + " ", "write exclusive:" + rc + " " + d + "/" + rc, "fsync exclusive:" + rc + " " + d + "/" + rc, "dirfsync dir:" + d + " " + d}
		if !slices.Equal(got, want) {
			t.Errorf("first delete trace %q, want %q", got, want)
		}
	})
}

// SEC-90 slice 5b: the slice's functions use no path primitive of the
// journals: no record is created, read, checked or fsynced, and no journal
// created or listed, by path, and none reads through a wrapper that pins
// the workspace again by path. The write paths of Start and Restart run only
// on an XFS workspace (persistentAdmission), which no test host provides,
// so this guard is what pins them (TestCreateInterruptDriverMirrorsProductionOrder
// also pins Start's order). sec90Slice5bGuardViolations holds the rules;
// TestSEC90Slice5bJournalPathPrimitivesGuardRejectsBypasses checks them on
// the bypasses a review found.
func TestSEC90Slice5bJournalPathPrimitivesGuard(t *testing.T) {
	funcs := map[string]map[string]bool{
		"stop_verification_publish_linux.go": {"verifyAndPublishStopLocked": true, "publicationCurrentLocked": true},
		"persistent.go":                      {"Start": true, "Inspect": true, "Stop": true, "historicalLocked": true, "stopLocked": true, "publishStopLocked": true, "lifecycleJournal": true, "historyForRecovery": true, "historyLocked": true, "historyAt": true, "failedCleanStart": true},
		"persistent_delete.go":               {"deleteLocked": true, "retainedCount": true, "retainedCountAt": true},
		"persistent_restart.go":              {"Restart": true, "restartNotDeleted": true, "restartNotDeletedAt": true},
		"persistent_journal.go":              {"pinPersistentWorkspace": true, "openPersistentJournal": true, "openPersistentJournalIfExists": true, "ensurePersistentJournal": true, "readJournalModeAt": true, "readPersistentDeletionReceipt": true},
		"fleet.go":                           {"fleetLegacyClear": true},
	}
	fset := token.NewFileSet()
	seen, want := 0, 0
	for file, names := range funcs {
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		found, bad := sec90Slice5bGuardViolations(fset, f, names)
		seen += found
		want += len(names)
		for _, b := range bad {
			t.Error(b)
		}
	}
	if seen != want {
		t.Fatalf("found %d of the %d guarded functions: the table is stale", seen, want)
	}
}

// sec90Slice5bGuardViolations checks the functions names of f and returns
// how many it found and their violations:
//
//   - a renamed or dot import of os, syscall, x/sys/unix, path/filepath or
//     io/ioutil (it would hide the primitives below from the guard);
//   - any reference, called or taken as a value, to a path primitive of the
//     journals or to a reader that pins the workspace again by path,
//     including the *at system calls, which take AT_FDCWD and a path, or a
//     descriptor without openat2's resolution rules (the guarded functions
//     act through the helpers of journal_beneath_linux.go);
//   - a journal name (persistentJournalName, persistentDeletionFamily, the
//     literal, or a string literal of four or more bytes inside it, so a
//     name split across a concatenation is caught) anywhere but as an
//     argument of the descriptor functions that open or create a journal
//     below a pinned workspace;
//   - the workspace path (m.p.Workspace, p.Workspace, workspace) passed to
//     any function but pinPersistentWorkspace, the error text of a missing
//     journal, and the path helpers of the other families this slice does
//     not change (the fences, the restart lineage, the retained disks and
//     the cold origin), none of which opens these journals.
//
// A function this misses can only take the journal through another
// argument (the profile, a descriptor): the move-away tests cover those.
func sec90Slice5bGuardViolations(fset *token.FileSet, f *ast.File, names map[string]bool) (int, []string) {
	return sec90JournalGuardViolations(fset, f, names, sec90Slice5bGuardRules())
}

// sec90GuardRules are the journals and helpers one slice's guard knows
// (sec90JournalGuardViolations).
type sec90GuardRules struct {
	// journals are the journal names, as identifiers and as literals.
	journals map[string]string
	// descriptorJournal are the functions that open or create a journal
	// below a pinned workspace: a journal name may be their argument.
	descriptorJournal map[string]bool
	// workspaceCallees may be given the workspace path; extraWorkspaceCallees
	// only in the function named.
	workspaceCallees      map[string]bool
	extraWorkspaceCallees map[string]map[string]bool
	// allowedBanned are the path primitives the function named may use.
	allowedBanned map[string]map[string]bool
	// workspaceFields are further selectors that name the workspace path
	// (slice 5d: the tenant prune's owner workspace, o.wsPath).
	workspaceFields map[string]bool
	// banned are further callees the guarded functions must not use
	// (slice 5f: the fleet's readers and writers that pin the fleet
	// directory again, f.entries, f.manager and f.writeRoute).
	banned map[string]bool
}

// sec90Slice5bGuardRules are slice 5b's: the lifecycle and deletion
// journals.
func sec90Slice5bGuardRules() sec90GuardRules {
	return sec90GuardRules{
		journals:          map[string]string{"persistentJournalName": persistentJournalName, "persistentDeletionFamily": persistentDeletionFamily},
		descriptorJournal: map[string]bool{"openPersistentJournal": true, "openPersistentJournalIfExists": true, "ensurePersistentJournal": true, "mkdirJournalAt": true, "sameJournalEntry": true},
		workspaceCallees: map[string]bool{
			"pinPersistentWorkspace": true, "missingPersistentJournal": true,
			"checkpointLifecycleFence": true, "checkpointRetirementFence": true,
			"readRestartLineage": true, "writeRestartPhase": true, "retiredRestartCount": true,
			"persistentDeletedAbsent": true, "persistentChainAbsent": true, "removePersistentChain": true,
			"checkColdOrigin": true, "coldRestartRoot": true,
		},
		// pinPersistentWorkspace is the one function that opens the
		// workspace by path (when the caller holds no lock).
		extraWorkspaceCallees: map[string]map[string]bool{"pinPersistentWorkspace": {"openJournalRoot": true, "os.NewFile": true}},
		allowedBanned:         map[string]map[string]bool{"pinPersistentWorkspace": {"openJournalRoot": true}},
	}
}

// sec90JournalGuardViolations is the guard of sec90Slice5bGuardViolations
// with the journals and helpers of rules.
func sec90JournalGuardViolations(fset *token.FileSet, f *ast.File, names map[string]bool, rules sec90GuardRules) (int, []string) {
	var bad []string
	for _, imp := range f.Imports {
		switch imp.Path.Value {
		case `"os"`, `"syscall"`, `"golang.org/x/sys/unix"`, `"path/filepath"`, `"io/ioutil"`:
			if imp.Name != nil {
				bad = append(bad, fmt.Sprintf("%s: import %s as %s hides its path primitives from the guard", fset.Position(imp.Pos()), imp.Path.Value, imp.Name.Name))
			}
		}
	}
	banned := map[string]bool{
		"writeExclusive": true, "readJournalMode": true, "readJournalFile": true, "readJournal": true, "syncDir": true, "execRead": true, "trusted": true,
		"openJournalRoot": true, "openTrustedRoot": true, "openTrustedJournal": true, "createTrustedJournalAt": true, "persistentLock": true,
		// The readers that pin the workspace again by path are for callers
		// that hold no pin: an operation that pinned its workspace reads
		// below it (historyAt, retainedCountAt, restartNotDeletedAt).
		"m.history": true, "m.historyForRecovery": true, "m.retainedCount": true, "restartNotDeleted": true,
	}
	for _, n := range []string{"Create", "CreateTemp", "Open", "OpenFile", "OpenRoot", "ReadFile", "WriteFile", "ReadDir", "Mkdir", "MkdirAll", "MkdirTemp", "Remove", "RemoveAll", "Rename", "Lstat", "Stat", "Chmod", "Chown", "Lchown", "Chtimes", "Link", "Symlink", "Readlink", "Truncate", "DirFS"} {
		banned["os."+n] = true
	}
	for _, pkg := range []string{"unix", "syscall"} {
		for _, n := range []string{"Open", "Creat", "Mkdir", "Lstat", "Stat", "Rename", "Unlink", "Rmdir", "Link", "Symlink", "Readlink", "Truncate", "Chmod", "Chown", "Lchown", "Access", "Statfs",
			"Openat", "Openat2", "Mkdirat", "Mknodat", "Fstatat", "Renameat", "Renameat2", "Unlinkat", "Linkat", "Symlinkat", "Readlinkat", "Fchmodat", "Fchownat", "Faccessat", "Faccessat2", "Utimensat"} {
			banned[pkg+"."+n] = true
		}
	}
	for _, n := range []string{"ReadFile", "WriteFile", "ReadDir", "TempFile", "TempDir"} {
		banned["ioutil."+n] = true
	}
	for n := range rules.banned {
		banned[n] = true
	}
	for _, n := range []string{"Walk", "WalkDir", "Glob", "EvalSymlinks"} {
		banned["filepath."+n] = true
	}
	descriptorJournal, workspaceCallees := rules.descriptorJournal, rules.workspaceCallees
	extraWorkspaceCallees, allowedBanned := rules.extraWorkspaceCallees, rules.allowedBanned
	callee := func(e ast.Expr) string {
		switch fun := e.(type) {
		case *ast.Ident:
			return fun.Name
		case *ast.SelectorExpr:
			if x, ok := fun.X.(*ast.Ident); ok {
				return x.Name + "." + fun.Sel.Name
			}
		}
		return ""
	}
	journalName := func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.Ident:
			_, ok := rules.journals[v.Name]
			return ok
		case *ast.BasicLit:
			if v.Kind != token.STRING {
				return false
			}
			s, err := strconv.Unquote(v.Value)
			if err != nil {
				return false
			}
			for _, j := range rules.journals {
				if s == j || strings.HasPrefix(s, j+"/") || len(s) >= 4 && strings.Contains(j, s) {
					return true
				}
			}
		}
		return false
	}
	// workspace reports whether e is the workspace path itself.
	workspace := func(e ast.Expr) bool {
		switch v := e.(type) {
		case *ast.SelectorExpr:
			return v.Sel.Name == "Workspace" || rules.workspaceFields[v.Sel.Name]
		case *ast.Ident:
			return v.Name == "workspace"
		}
		return false
	}
	seen := 0
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || !names[fn.Name.Name] || fn.Body == nil {
			continue
		}
		seen++
		name := fn.Name.Name
		at := func(n ast.Node, format string, args ...any) {
			bad = append(bad, fmt.Sprintf("%s: %s: ", fset.Position(n.Pos()), name)+fmt.Sprintf(format, args...))
		}
		// The journal names and the workspace path are allowed only as
		// direct arguments of the calls listed above.
		allowed := map[ast.Node]bool{}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				c := callee(call.Fun)
				for _, a := range call.Args {
					if descriptorJournal[c] && journalName(a) || workspace(a) && (workspaceCallees[c] || extraWorkspaceCallees[name][c]) {
						allowed[a] = true
					}
				}
			}
			return true
		})
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if allowed[n] {
				return false
			}
			if e, ok := n.(ast.Expr); ok && workspace(e) {
				at(n, "uses the workspace path outside pinPersistentWorkspace and the other families' helpers")
				return false
			}
			if journalName(n) {
				at(n, "uses a journal name outside a descriptor open")
				return false
			}
			switch v := n.(type) {
			case *ast.SelectorExpr:
				if c := callee(v); banned[c] && !allowedBanned[name][c] {
					at(v, "refers to %s, a path primitive of the journals", c)
				}
				if _, ok := v.X.(*ast.Ident); ok {
					return false
				}
			case *ast.Ident:
				if banned[v.Name] && !allowedBanned[name][v.Name] {
					at(v, "refers to %s, a path primitive of the journals", v.Name)
				}
			}
			return true
		})
	}
	return seen, bad
}

// SEC-90 slice 5b (review): the guard rejects the bypasses of its first
// form, each of which kept a path write in Start's or Restart's XFS-only
// write paths past it: a path primitive taken as a value, a path open the
// first form did not list (openJournalRoot), a helper of another file that
// pins the journal again by path (createTrustedJournalAt), a helper outside
// the guarded functions given the workspace, and a renamed import. The
// guarded functions themselves pass (TestSEC90Slice5bJournalPathPrimitivesGuard).
func TestSEC90Slice5bJournalPathPrimitivesGuardRejectsBypasses(t *testing.T) {
	const header = "package hostruntime\n\nimport (\n\t\"os\"\n\t\"path/filepath\"\n)\n\nvar _ = os.Getpid\nvar _ = filepath.Join\n\n"
	for _, c := range []struct{ name, src string }{
		{"function value", `func (m *PersistentManager) Start() error {
	write := writeExclusive
	return write(filepath.Join(m.p.Workspace, persistentJournalName), "x.intent.json", nil)
}`},
		{"unlisted path open", `func (m *PersistentManager) Restart() error {
	byPath, e := openJournalRoot(filepath.Join(m.p.Workspace, persistentJournalName))
	if e != nil {
		return e
	}
	return writeExclusiveAt(byPath, "x.intent.json", nil)
}`},
		{"helper of another file", `func (m *PersistentManager) Start() error {
	dir, e := createTrustedJournalAt(m.p.Workspace, persistentJournalName)
	if e != nil {
		return e
	}
	return writeExclusiveAt(dir, "x.intent.json", nil)
}`},
		{"unguarded helper given the workspace", `func (m *PersistentManager) Restart() error {
	return restartStoppedRecord(m.p.Workspace, "x.stopped.json", nil)
}`},
		{"journal path built from a literal", `func (m *PersistentManager) Start() error {
	dir := "persistent"
	return writeExclusiveAt(nil, dir, nil)
}`},
		{"method value of a re-pinning reader", `func (m *PersistentManager) Start() error {
	read := m.history
	_, e := read()
	return e
}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "bypass.go", header+c.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			found, bad := sec90Slice5bGuardViolations(fset, f, map[string]bool{"Start": true, "Restart": true})
			if found != 1 || len(bad) == 0 {
				t.Fatalf("guard accepted the bypass (%d functions found)", found)
			}
		})
	}
	t.Run("renamed import", func(t *testing.T) {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "bypass.go", "package hostruntime\n\nimport sys \"syscall\"\n\nfunc Start() { sys.Mkdir(\"x\", 0) }\n", parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if _, bad := sec90Slice5bGuardViolations(fset, f, map[string]bool{"Start": true}); len(bad) == 0 {
			t.Fatal("guard accepted a renamed syscall import")
		}
	})
	t.Run("descriptor form", func(t *testing.T) {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "clean.go", header+`func (m *PersistentManager) Start() error {
	root, e := pinPersistentWorkspace(m.lock, m.p.Workspace)
	if e != nil {
		return e
	}
	dir, e := ensurePersistentJournal(root, persistentJournalName, nil)
	if e != nil {
		return e
	}
	return writeExclusiveAt(dir, "x.intent.json", nil)
}`, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if found, bad := sec90Slice5bGuardViolations(fset, f, map[string]bool{"Start": true}); found != 1 || len(bad) != 0 {
			t.Fatalf("guard refused the descriptor form: %v", bad)
		}
	})
}

// SEC-90 slice 5b: a journal exchanged with a relative symlink that stays
// beneath the workspace (RESOLVE_BENEATH alone would not refuse it) is
// never followed by the stop or Delete.
func TestSEC90LifecycleWritersRefuseSymlinkBeneathWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, which := range []string{persistentJournalName, persistentDeletionFamily} {
		t.Run(which, func(t *testing.T) {
			s := newSEC90Life(t)
			other := filepath.Join(s.ws(), which+"-other")
			if err := os.Mkdir(other, 0o700); err != nil {
				t.Fatal(err)
			}
			alt := filepath.Join(s.ws(), "alt")
			if err := os.Symlink(which+"-other", alt); err != nil {
				t.Fatal(err)
			}
			n := 0
			if bad := hostpathtest.ExchangeLoop(t, filepath.Join(s.ws(), which), alt, 2*time.Second, func() string {
				n++
				var err error
				var id string
				if n%2 == 0 {
					id, err = s.stopNext()
					if err == nil {
						sec90Collect(s.journal, id+".intent.json", id+".stop-intent.json", id+".stopped.json")
					}
				} else {
					id, err = s.deleteNext()
					if err == nil {
						sec90Collect(s.deletions, id+".intent.json", id+".receipt.json")
						sec90Collect(s.journal, id+".intent.json", id+".stopped.json")
					}
				}
				if err != nil && !sec65Recovery(err) {
					return "untyped refusal: " + err.Error()
				}
				if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
					return "published a record through a symlink beneath the workspace"
				}
				return ""
			}); bad != "" {
				t.Fatal(bad)
			}
		})
	}
}
