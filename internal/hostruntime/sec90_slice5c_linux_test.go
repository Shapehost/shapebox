//go:build linux

package hostruntime

// SEC-90 slice 5c: the shutdown journal acts below descriptors. The writer
// (recordShutdown: StopAuthorized's intent and the backend's request and
// fallback records) pins the workspace once from the owner lock (by path
// when the manager holds none), creates and opens persistent-shutdown below
// it, checks it on its descriptor, fsyncs the workspace through the pin and
// reads and creates its record below the journal. StopAuthorized's
// historical answer reads the history below the workspace whose lock it
// takes. The drain's shutdown history reader (verifyCompletedShutdownHistory)
// pins the workspace without following a final symlink, opens the shutdown
// journal and each terminal journal below it, checks them on their
// descriptors, and lists and reads below them. The writers race in writer
// mode and the readers in reader mode; each operation is checked with the
// opened directory (or the pinned workspace) moved away inside the call
// (persistentJournalOpenedHook, persistentWorkspaceLockedHook), on its
// descriptor checks, with a descriptor count with the garbage collector off,
// and its durable trace and its answers are compared with its path form's
// (sec90_slice5c_path_forms_linux_test.go).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestprotocol"
	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// sec90Shut is a persistent manager whose workspace is a hostpathtest root,
// with a start (testID) stopped by StopAuthorized: its shutdown intent and
// request in the shutdown journal and its stopped record, with the shutdown
// proof, in the lifecycle journal. journal and shutdown are genuine
// descriptors of both journals for planting and collecting records.
type sec90Shut struct {
	m        *PersistentManager
	journal  *os.File
	shutdown *os.File
	n        int
	// pool holds planted running victims for stopNext; victim the one a
	// lazily planting writer (the races) has pending.
	pool   []string
	victim string
}

var sec90ShutCommand = strings.Repeat("b", 64)

// sec90StopOp is the stop operation of a start: fixed per start, so a retry
// is a replay.
func sec90StopOp(id string) string { return "e" + id[1:] }

func newSEC90ShutEmpty(t *testing.T) *sec90Shut {
	t.Helper()
	p, _ := fixture(t)
	p.Workspace = hostpathtest.NewRoot(t)
	s := &sec90Shut{m: &PersistentManager{ctx: context.Background(), p: p}}
	if err := os.Mkdir(s.dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	s.journal = sec90Genuine(t, s.dir())
	t.Cleanup(func() {
		s.m.session = nil
		s.m.releaseLock()
	})
	return s
}

func newSEC90Shut(t *testing.T) *sec90Shut {
	t.Helper()
	s := newSEC90ShutEmpty(t)
	s.plant(t, testID)
	if err := s.stopAuthorized(testID, false); err != nil {
		t.Fatal(err)
	}
	s.shutdown = sec90Genuine(t, s.shutdownDir())
	return s
}

func (s *sec90Shut) ws() string          { return s.m.p.Workspace }
func (s *sec90Shut) dir() string         { return filepath.Join(s.ws(), persistentJournalName) }
func (s *sec90Shut) shutdownDir() string { return filepath.Join(s.ws(), persistentShutdownFamily) }
func (s *sec90Shut) checkpointDir() string {
	return filepath.Join(s.ws(), checkpointJournalName)
}

// running is the started record of id.
func (s *sec90Shut) running(id string) PersistentStatus {
	r := observationFixture()
	r.OperationID = id
	r.ProfileSHA256 = profileHash(s.m.p)
	r.CommandSHA256 = sec90ShutCommand
	return r
}

// evidence is the shutdown intent's evidence of id.
func (s *sec90Shut) evidence(id string) ShutdownEvidence {
	r := s.running(id)
	return ShutdownEvidence{Version: 1, StopOperationID: sec90StopOp(id), StartOperationID: id, StartCommandSHA256: sec90ShutCommand, GuestBootID: r.GuestBootID}
}

// plant publishes id's intent and started records below the genuine
// lifecycle journal: a running start.
func (s *sec90Shut) plant(t *testing.T, id string) {
	t.Helper()
	if err := s.plantErr(id); err != nil {
		t.Fatal(err)
	}
}

func (s *sec90Shut) plantErr(id string) error {
	r := s.running(id)
	intent := r
	intent.State, intent.GuestBootID, intent.Evidence = "starting", "", Evidence{}
	if err := writeExclusiveAt(s.journal, id+".intent.json", intent); err != nil {
		return err
	}
	return writeExclusiveAt(s.journal, id+".started.json", r)
}

// prePlant plants k running victims for stopNext before the test, so a
// refused call changes nothing.
func (s *sec90Shut) prePlant(t *testing.T, k int) {
	t.Helper()
	for range k {
		s.n++
		id := sec90ID(9600000 + s.n)
		s.plant(t, id)
		s.pool = append(s.pool, id)
	}
}

// next is the next victim: the first planted one, else one planted now.
func (s *sec90Shut) next() (string, error) {
	if len(s.pool) > 0 {
		return s.pool[0], nil
	}
	if s.victim == "" {
		s.n++
		id := sec90ID(9600000 + s.n)
		if err := s.plantErr(id); err != nil {
			return "", err
		}
		s.victim = id
	}
	return s.victim, nil
}

func (s *sec90Shut) done(id string) {
	if len(s.pool) > 0 && s.pool[0] == id {
		s.pool = s.pool[1:]
	} else if s.victim == id {
		s.victim = ""
	}
}

// stopAuthorized stops the running id with StopAuthorized (or its path
// form) under the owner lock, with a fake shutdown backend that writes the
// request record: the shutdown intent and request, then the stop intent and
// the stopped record with the shutdown proof.
func (s *sec90Shut) stopAuthorized(id string, path bool) error {
	lock, err := persistentProfileLock(s.m.p)
	if err != nil {
		return err
	}
	s.m.lock = lock
	s.m.session = &authorizedShutdownFake{}
	s.m.active = s.running(id)
	var r PersistentStatus
	if path {
		r, err = sec90PathStopAuthorized(s.m, context.Background(), id, sec90ShutCommand, sec90StopOp(id))
	} else {
		r, err = s.m.StopAuthorized(context.Background(), id, sec90ShutCommand, sec90StopOp(id))
	}
	s.m.session = nil
	s.m.releaseLock()
	if err == nil && (r.State != "stopped" || r.Shutdown == nil || r.Shutdown.StopOperationID != sec90StopOp(id)) {
		err = fmt.Errorf("stop %+v", r)
	}
	return err
}

// stopNext stops the next victim: a repeatable writer.
func (s *sec90Shut) stopNext() (string, error) {
	id, err := s.next()
	if err != nil {
		return "", err
	}
	if err = s.stopAuthorized(id, false); err == nil {
		s.done(id)
	}
	return id, err
}

// collect removes a stopped victim's records from both genuine journals.
func (s *sec90Shut) collect(id string) {
	sec90Collect(s.shutdown, id+".intent.json", id+".request.json")
	sec90Collect(s.journal, id+".intent.json", id+".started.json", id+".stop-intent.json", id+".stopped.json")
}

// stopReplay is StopAuthorized of the stopped testID without a session: the
// historical answer, read under the owner lock it takes.
func (s *sec90Shut) stopReplay() error { return s.stopReplayWith(false) }

func (s *sec90Shut) stopReplayWith(path bool) error {
	var r PersistentStatus
	var err error
	if path {
		r, err = sec90PathStopAuthorized(s.m, context.Background(), testID, sec90ShutCommand, sec90StopOp(testID))
	} else {
		r, err = s.m.StopAuthorized(context.Background(), testID, sec90ShutCommand, sec90StopOp(testID))
	}
	if err == nil && (r.OperationID != testID || r.State != "stopped" || r.Shutdown == nil) {
		err = fmt.Errorf("stop replay %+v", r)
	}
	return err
}

// record is recordShutdown of testID's intent again: a durable read of the
// prior record, which must be equal (no write).
func (s *sec90Shut) record() error { return s.recordWith(false) }

func (s *sec90Shut) recordWith(path bool) error {
	if path {
		return sec90PathRecordShutdown(s.m, "intent", s.evidence(testID))
	}
	return s.m.recordShutdown("intent", s.evidence(testID))
}

// recordNext records the intent of a new start: a repeatable writer.
func (s *sec90Shut) recordNext() (string, error) {
	s.n++
	id := sec90ID(9700000 + s.n)
	return id, s.m.recordShutdown("intent", s.evidence(id))
}

// drain is the drain's shutdown history reader of the workspace.
func (s *sec90Shut) drain() error { return s.drainWith(false) }

func (s *sec90Shut) drainWith(path bool) error {
	if path {
		return sec90PathVerifyCompletedShutdownHistory(context.Background(), s.ws(), nil)
	}
	return verifyCompletedShutdownHistory(context.Background(), s.ws(), nil)
}

// resumed makes testID a checkpoint-resumed start: its terminal is the
// checkpoint journal's checkpoint-stopped record (a copy of the stopped
// record), and the returned history says so.
func (s *sec90Shut) resumed(t *testing.T) *CheckpointDrainHistory {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(s.dir(), testID+".stopped.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stopped PersistentStatus
	if err = json.Unmarshal(raw, &stopped); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(s.checkpointDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	cp := sec90Genuine(t, s.checkpointDir())
	if err = writeExclusiveAt(cp, testID+".checkpoint-stopped.json", stopped); err != nil {
		t.Fatal(err)
	}
	// The lifecycle journal's terminal of a resumed start is not read.
	sec90Collect(s.journal, testID+".stopped.json")
	return &CheckpointDrainHistory{
		CheckpointResumed: map[string]bool{testID: true},
		Operations:        map[string]CheckpointDrainedOperation{testID: {CommandSHA256: stopped.CommandSHA256, ProfileSHA256: stopped.ProfileSHA256, StartedAt: stopped.StartedAt, ExitedAt: *stopped.StoppedAt}},
	}
}

func (s *sec90Shut) drainResumedWith(h *CheckpointDrainHistory, path bool) error {
	if path {
		return sec90PathVerifyCompletedShutdownHistory(context.Background(), s.ws(), h)
	}
	return verifyCompletedShutdownHistory(context.Background(), s.ws(), h)
}

// sec90StopRefused is the races' refusal of StopAuthorized: the typed
// refusals, and ErrProfileConflict of the checkpoint stop, to which
// StopAuthorized dispatches when the checkpoint lifecycle fence (another
// family's, unchanged here) cannot read a workspace exchanged with a symlink;
// it refuses before any write.
func sec90StopRefused(err error) bool {
	return sec65Recovery(err) || errors.Is(err, ErrProfileConflict)
}

func sec90Slice5cWriters() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "shutdown-stop-authorized", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			s := newSEC90Shut(t)
			return hostpathtest.Record{Root: s.ws(), Target: filepath.Join(s.shutdownDir(), testID+".intent.json"), Refused: sec90StopRefused, Writes: true, Read: func() error {
				id, err := s.stopNext()
				if err == nil {
					s.collect(id)
				}
				return err
			}}
		}},
		{Name: "shutdown-record", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			s := newSEC90Shut(t)
			return hostpathtest.Record{Root: s.ws(), Target: filepath.Join(s.shutdownDir(), testID+".intent.json"), Refused: sec65Recovery, Writes: true, Read: func() error {
				id, err := s.recordNext()
				if err == nil {
					sec90Collect(s.shutdown, id+".intent.json")
				}
				return err
			}}
		}},
	}
}

func sec90Slice5cReaders() []hostpathtest.Reader {
	shut := func(target func(s *sec90Shut) string, read func(s *sec90Shut) error, refused func(error) bool) func(t *testing.T) hostpathtest.Record {
		return func(t *testing.T) hostpathtest.Record {
			s := newSEC90Shut(t)
			return hostpathtest.Record{Root: s.ws(), Target: target(s), Refused: refused, Read: func() error { return read(s) }}
		}
	}
	intent := func(s *sec90Shut) string { return filepath.Join(s.shutdownDir(), testID+".intent.json") }
	request := func(s *sec90Shut) string { return filepath.Join(s.shutdownDir(), testID+".request.json") }
	stopped := func(s *sec90Shut) string { return filepath.Join(s.dir(), testID+".stopped.json") }
	return []hostpathtest.Reader{
		{Name: "shutdown-record-replay", NeedsRoot: true, Build: shut(intent, (*sec90Shut).record, sec65Recovery)},
		{Name: "shutdown-stop-replay", NeedsRoot: true, Build: shut(stopped, (*sec90Shut).stopReplay, sec90StopRefused)},
		{Name: "shutdown-drain", NeedsRoot: true, Build: shut(request, (*sec90Shut).drain, sec65Recovery)},
		{Name: "shutdown-drain-terminal", NeedsRoot: true, Build: shut(stopped, (*sec90Shut).drain, sec65Recovery)},
		{Name: "shutdown-drain-checkpoint-terminal", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			s := newSEC90Shut(t)
			h := s.resumed(t)
			return hostpathtest.Record{Root: s.ws(), Target: filepath.Join(s.checkpointDir(), testID+".checkpoint-stopped.json"), Refused: sec65Recovery, Read: func() error { return s.drainResumedWith(h, false) }}
		}},
	}
}

// No slice 5c writer or reader is a known loser: each pins its workspace
// once and acts below it.
func TestSEC90AncestorAndRootRacesAgainstShutdownJournalWriters(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice5cWriters(), nil)
}

func TestSEC90AncestorAndRootRacesAgainstShutdownJournalReaders(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice5cReaders(), nil)
}

// sec90ShutRecords are the fixture's records, by journal.
var (
	sec90ShutJournal  = []string{testID + ".intent.json", testID + ".started.json", testID + ".stop-intent.json", testID + ".stopped.json"}
	sec90ShutShutdown = []string{testID + ".intent.json", testID + ".request.json"}
)

// sec90ShutGarbage names every record of the journals below the workspace,
// for a copy that garbles them.
func sec90ShutGarbage(t *testing.T, ws string) []string {
	t.Helper()
	var garbage []string
	for _, dir := range []string{persistentJournalName, persistentShutdownFamily, checkpointJournalName} {
		for _, n := range sec90DirNames(t, filepath.Join(ws, dir)) {
			garbage = append(garbage, filepath.Join(dir, n))
		}
	}
	return garbage
}

// SEC-90 slice 5c: every operation acts below the directory it opened. The
// opened journal (or the pinned workspace) is moved away inside the call; a
// copy takes its path ("replaced": its records are not records where a read
// by path would notice) or nothing does ("missing"). The operation must
// succeed, change only the moved tree, leave the tree at the path as it was,
// and make no barrier on it.
func TestSEC90Slice5cActsBelowOpenedDirectory(t *testing.T) {
	type moveCase struct {
		name   string
		phases []string
		setup  func(t *testing.T) (run func() error, opened, move string, garbage []string, check func(t *testing.T, moved string))
	}
	both := []string{"replaced", "missing"}
	replaced := []string{"replaced"}
	shutdownReader := func(read func(s *sec90Shut) error) func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
		return func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Shut(t)
			return func() error { return read(s) }, s.shutdownDir(), s.shutdownDir(), sec90ShutShutdown, func(t *testing.T, moved string) { sec90Holds(t, moved, sec90ShutShutdown) }
		}
	}
	lifecycleReader := func(read func(s *sec90Shut) error) func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
		return func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Shut(t)
			return func() error { return read(s) }, s.dir(), s.dir(), sec90ShutJournal, func(t *testing.T, moved string) { sec90Holds(t, moved, sec90ShutJournal) }
		}
	}
	// The workspace moves when it is pinned; the copy at its path holds
	// records that are not records in every journal.
	workspace := func(read func(s *sec90Shut) error) func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
		return func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Shut(t)
			return func() error { return read(s) }, s.ws(), s.ws(), sec90ShutGarbage(t, s.ws()), func(t *testing.T, moved string) {
				sec90Holds(t, filepath.Join(moved, persistentShutdownFamily), sec90ShutShutdown)
				sec90Holds(t, filepath.Join(moved, persistentJournalName), sec90ShutJournal)
			}
		}
	}
	newID := sec90ID(9700001)
	newRecord := func(s *sec90Shut) error { _, err := s.recordNext(); return err }
	cases := []moveCase{
		{"record-replay", both, shutdownReader((*sec90Shut).record)},
		{"record-replay-workspace", replaced, workspace((*sec90Shut).record)},
		// The record of a new start is created below the journal opened.
		{"record-new", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Shut(t)
			return func() error { return newRecord(s) }, s.shutdownDir(), s.shutdownDir(), nil, func(t *testing.T, moved string) {
				sec90Holds(t, moved, append(slices.Clone(sec90ShutShutdown), newID+".intent.json"))
			}
		}},
		{"record-new-workspace", replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Shut(t)
			return func() error { return newRecord(s) }, s.ws(), s.ws(), sec90ShutGarbage(t, s.ws()), func(t *testing.T, moved string) {
				sec90Holds(t, filepath.Join(moved, persistentShutdownFamily), append(slices.Clone(sec90ShutShutdown), newID+".intent.json"))
			}
		}},
		// The first record creates the journal below the workspace it
		// pinned, and makes its entry durable there.
		{"record-first-workspace", replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90ShutEmpty(t)
			return func() error { return s.record() }, s.ws(), s.ws(), nil, func(t *testing.T, moved string) {
				sec90Holds(t, filepath.Join(moved, persistentShutdownFamily), []string{testID + ".intent.json"})
			}
		}},
		{"drain", both, shutdownReader((*sec90Shut).drain)},
		{"drain-terminal", both, lifecycleReader((*sec90Shut).drain)},
		{"drain-workspace", replaced, workspace((*sec90Shut).drain)},
		{"drain-checkpoint-terminal", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Shut(t)
			h := s.resumed(t)
			want := []string{testID + ".checkpoint-stopped.json"}
			return func() error { return s.drainResumedWith(h, false) }, s.checkpointDir(), s.checkpointDir(), want, func(t *testing.T, moved string) { sec90Holds(t, moved, want) }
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

// SEC-90 slice 5c: the operations that hold the owner lock act below the
// workspace they locked, not one they open again by path. The locked
// workspace is moved away between the lock and the pin
// (persistentWorkspaceLockedHook) and a copy whose journals hold records
// that are not records takes its path: the call must succeed below the
// moved journals, leave the copy as it was and make no barrier on it. The
// stop pins the locked workspace for each record (the shutdown intent and
// request, the stop intent and stopped record): every one lands in the moved
// workspace.
func TestSEC90Slice5cActsBelowLockedWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	victim := sec90ID(9600001)
	for _, c := range []struct {
		name               string
		plant              int
		call               func(s *sec90Shut) error
		journal, shutdowns []string
	}{
		{"stop-authorized", 1, func(s *sec90Shut) error { _, err := s.stopNext(); return err },
			[]string{victim + ".intent.json", victim + ".started.json", victim + ".stop-intent.json", victim + ".stopped.json"},
			[]string{victim + ".intent.json", victim + ".request.json"}},
		{"stop-replay", 0, (*sec90Shut).stopReplay, nil, nil},
		// recordShutdown under the lock of a running start.
		{"record-locked", 0, func(s *sec90Shut) error {
			lock, err := persistentProfileLock(s.m.p)
			if err != nil {
				return err
			}
			s.m.lock = lock
			defer s.m.releaseLock()
			return s.m.recordShutdown("intent", s.evidence(victim))
		}, nil, []string{victim + ".intent.json"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSEC90Shut(t)
			s.prePlant(t, c.plant)
			ws := s.ws()
			moved, copied := sec90ShutLockedMove(t, ws)
			if err := sec90NoBarrierAt(t, ws, func() error { return c.call(s) }); err != nil {
				t.Fatal(err)
			}
			if *copied == nil {
				t.Fatal("the call did not reach the seam between its lock and its pin")
			}
			if got := sec90Tree(t, ws); !maps.Equal(got, *copied) {
				t.Errorf("the copy at the path changed:\n  was %v\n  now %v", *copied, got)
			}
			journal := slices.Clone(sec90ShutJournal)
			if c.plant == 0 || c.journal != nil {
				journal = append(journal, c.journal...)
			}
			if c.plant > 0 && c.journal == nil {
				journal = append(journal, victim+".intent.json", victim+".started.json")
			}
			sec90Holds(t, filepath.Join(moved, persistentJournalName), journal)
			sec90Holds(t, filepath.Join(moved, persistentShutdownFamily), append(slices.Clone(sec90ShutShutdown), c.shutdowns...))
		})
	}
}

// sec90ShutLockedMove is sec90LockedMove with the shutdown fixture's
// garbage: the copy's records in every journal are not records.
func sec90ShutLockedMove(t *testing.T, ws string) (string, *map[string]string) {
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
		sec90CopyTree(t, moved, ws, sec90ShutGarbage(t, moved)...)
		*copied = sec90Tree(t, ws)
	}
	t.Cleanup(func() { persistentWorkspaceLockedHook = nil })
	return moved, copied
}

// sec90Slice5cOp is one of the slice's operations with the directories it
// checks and the rule of its journal: the writer's private journal (the
// helper's user, mode bits 0700) or the drain's trusted one (root-owned,
// not group- or other-writable).
type sec90Slice5cOp struct {
	name    string
	private bool
	build   func(t *testing.T) (workspace, dir string, run func() error)
}

func sec90Slice5cOps() []sec90Slice5cOp {
	op := func(dir func(s *sec90Shut) string, plant int, read func(s *sec90Shut) error) func(t *testing.T) (string, string, func() error) {
		return func(t *testing.T) (string, string, func() error) {
			s := newSEC90Shut(t)
			s.prePlant(t, plant)
			return s.ws(), dir(s), func() error { return read(s) }
		}
	}
	shutdown := (*sec90Shut).shutdownDir
	journal := (*sec90Shut).dir
	stopNext := func(s *sec90Shut) error { _, err := s.stopNext(); return err }
	recordNext := func(s *sec90Shut) error { _, err := s.recordNext(); return err }
	return []sec90Slice5cOp{
		{"record-replay", true, op(shutdown, 0, (*sec90Shut).record)},
		{"record-new", true, op(shutdown, 0, recordNext)},
		{"stop-authorized", true, op(shutdown, 30, stopNext)},
		{"stop-replay", true, op(journal, 0, (*sec90Shut).stopReplay)},
		{"drain", false, op(shutdown, 0, (*sec90Shut).drain)},
		{"drain-terminal", false, op(journal, 0, (*sec90Shut).drain)},
		{"drain-checkpoint-terminal", false, func(t *testing.T) (string, string, func() error) {
			s := newSEC90Shut(t)
			h := s.resumed(t)
			return s.ws(), s.checkpointDir(), func() error { return s.drainResumedWith(h, false) }
		}},
	}
}

// SEC-90 slice 5c: every operation checks the pinned workspace on its
// descriptor with trusted's rule (root-owned, not group- or other-writable)
// and each journal as its path form checked it: the writer's journal is the
// helper's, mode bits 0700 (a setgid journal passes, as it passed the path
// form's Perm() check); the drain's journals follow trusted's rule (a
// root-owned 0750 or 0711 journal passes, as it passed trusted). A refused
// operation leaves the workspace as it was, and the restored tree works
// again.
func TestSEC90Slice5cChecksOnDescriptor(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	type check struct {
		workspace bool
		mode      os.FileMode
		owner     int
		// pass: the private and the trusted rule's answers.
		private, trusted bool
	}
	checks := []check{
		{true, 0o720, 0, false, false}, {true, 0o702, 0, false, false}, {true, 0o700, 1000, false, false},
		{false, 0o750, 0, false, true}, {false, 0o711, 0, false, true}, {false, 0o720, 0, false, false}, {false, 0o702, 0, false, false},
		{false, 0o700, 1000, false, false}, {false, 0o700 | os.ModeSetgid, 0, true, true},
	}
	for _, op := range sec90Slice5cOps() {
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
				pass := c.trusted
				if op.private {
					pass = c.private
				}
				if pass {
					if err != nil {
						t.Errorf("%s mode %o owner %d: %v, the path form accepted it", target, c.mode, c.owner, err)
					}
					continue
				}
				if err == nil || !sec90Typed(err) {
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

// SEC-90 slice 5c: the checks are made on the descriptors, not repeated on
// the path. Right after the workspace is pinned (or the journal opened) it
// is moved away and made group-writable, and a copy that passes every check
// takes its path: the operation refuses, and neither tree changes.
func TestSEC90Slice5cChecksPinnedDirectories(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, op := range sec90Slice5cOps() {
		for _, which := range []string{"workspace", "journal"} {
			t.Run(op.name+"/"+which, func(t *testing.T) {
				ws, dir, run := op.build(t)
				if err := run(); err != nil {
					t.Fatal(err)
				}
				target := dir
				if which == "workspace" {
					target = ws
				}
				var copied map[string]string
				moved := sec90OnLifecycleOpen(t, target, target, func(moved string) {
					sec90CopyTree(t, moved, target)
					copied = sec90Tree(t, target)
					if err := os.Chmod(moved, 0o720); err != nil {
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

// SEC-90 slice 5c: the readers and the writer keep their answers at the
// edges, each against its path form: the same success, or a refusal of the
// same kind (typed, not found, or the kernel's). Three answers change,
// deliberately, and are pinned here: a writer without a lock followed a
// workspace that is a symlink (which profile validation refuses) and now
// refuses it (ErrRecoveryRequired); the drain refused a journal that is a
// file, and a workspace that is a file, with an untyped error and now with
// trusted's refusal (errUntrustedNamespace).
func TestSEC90Slice5cReaderEdges(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	kind := func(err error) string {
		switch {
		case err == nil:
			return "ok"
		case os.IsNotExist(err):
			return "not-found"
		case errors.Is(err, ErrRecoveryRequired):
			return "recovery"
		case errors.Is(err, errUntrustedNamespace):
			return "untrusted"
		case errors.Is(err, context.Canceled):
			return "canceled"
		case errors.Is(err, ErrNotFound):
			return "not-found-start"
		}
		var errno syscall.Errno
		if errors.As(err, &errno) {
			return "errno " + errno.Error()
		}
		return "other: " + err.Error()
	}
	same := func(t *testing.T, what string, product, path error) {
		t.Helper()
		if kind(product) != kind(path) {
			t.Errorf("%s: %v (%s), the path form %v (%s)", what, product, kind(product), path, kind(path))
		}
	}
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
		"missing": func(t *testing.T, dir string) {
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
		},
	}
	// Each case runs the product and the path form on two identical
	// fixtures.
	pair := func(t *testing.T, what string, prepare func(t *testing.T, s *sec90Shut), call func(s *sec90Shut, path bool) error) (error, error) {
		t.Helper()
		var errs [2]error
		for i, path := range []bool{false, true} {
			s := newSEC90Shut(t)
			prepare(t, s)
			errs[i] = call(s, path)
		}
		return errs[0], errs[1]
	}
	drain := func(s *sec90Shut, path bool) error { return s.drainWith(path) }
	record := func(s *sec90Shut, path bool) error { return s.recordWith(path) }
	replay := func(s *sec90Shut, path bool) error { return s.stopReplayWith(path) }
	for name, plant := range swap {
		for _, j := range []struct {
			name string
			dir  func(s *sec90Shut) string
		}{{"shutdown", (*sec90Shut).shutdownDir}, {"lifecycle", (*sec90Shut).dir}} {
			t.Run("journal-"+j.name+"-"+name, func(t *testing.T) {
				prepare := func(t *testing.T, s *sec90Shut) { plant(t, j.dir(s)) }
				product, path := pair(t, "drain", prepare, drain)
				if name == "file" {
					// Changed: trusted's untyped "directory required" is
					// now its typed refusal.
					if !errors.Is(product, errUntrustedNamespace) || path == nil || errors.Is(path, errUntrustedNamespace) {
						t.Errorf("drain of a journal that is a file: %v, the path form %v", product, path)
					}
				} else {
					same(t, "drain", product, path)
				}
				if j.name == "shutdown" {
					// A missing journal is created again by both.
					product, path = pair(t, "record", prepare, record)
				} else {
					product, path = pair(t, "stop replay", prepare, replay)
				}
				same(t, j.name, product, path)
			})
		}
		t.Run("workspace-"+name, func(t *testing.T) {
			prepare := func(t *testing.T, s *sec90Shut) {
				// The workspace is replaced at its path; the manager's lock
				// is not held.
				plant(t, s.ws())
			}
			product, path := pair(t, "drain", prepare, drain)
			switch name {
			case "file":
				if !errors.Is(product, errUntrustedNamespace) || path == nil {
					t.Errorf("drain of a workspace that is a file: %v, the path form %v", product, path)
				}
			default:
				same(t, "drain", product, path)
			}
			product, path = pair(t, "record", prepare, record)
			switch name {
			case "symlink":
				// Changed: the path form followed it.
				if !errors.Is(product, ErrRecoveryRequired) || path != nil {
					t.Errorf("record in a workspace that is a symlink: %v, the path form %v", product, path)
				}
			case "file":
				// Changed: the path form's mkdir failed with ENOTDIR.
				if !errors.Is(product, ErrRecoveryRequired) || !errors.Is(path, syscall.ENOTDIR) {
					t.Errorf("record in a workspace that is a file: %v, the path form %v", product, path)
				}
			default:
				same(t, "record", product, path)
			}
		})
	}
	t.Run("checkpoint-journal", func(t *testing.T) {
		for name, plant := range swap {
			var errs [2]error
			for i, path := range []bool{false, true} {
				s := newSEC90Shut(t)
				h := s.resumed(t)
				plant(t, s.checkpointDir())
				errs[i] = s.drainResumedWith(h, path)
			}
			if name == "file" {
				if !errors.Is(errs[0], errUntrustedNamespace) || errs[1] == nil {
					t.Errorf("%s: %v, the path form %v", name, errs[0], errs[1])
				}
				continue
			}
			same(t, "checkpoint "+name, errs[0], errs[1])
		}
	})
	// A start the drain needs no terminal journal for opens none: a
	// shutdown journal with no record passes without a lifecycle journal.
	t.Run("empty-shutdown-journal", func(t *testing.T) {
		product, path := pair(t, "drain", func(t *testing.T, s *sec90Shut) {
			sec90Collect(s.shutdown, sec90ShutShutdown...)
			if err := os.RemoveAll(s.dir()); err != nil {
				t.Fatal(err)
			}
		}, drain)
		if product != nil {
			t.Errorf("empty shutdown journal: %v", product)
		}
		same(t, "empty", product, path)
	})
	t.Run("record-edges", func(t *testing.T) {
		for _, c := range []struct {
			name    string
			prepare func(t *testing.T, s *sec90Shut)
		}{
			{"symlink-record", func(t *testing.T, s *sec90Shut) {
				p := filepath.Join(s.shutdownDir(), testID+".intent.json")
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("x", p); err != nil {
					t.Fatal(err)
				}
			}},
			{"different-record", func(t *testing.T, s *sec90Shut) {
				sec90Collect(s.shutdown, testID+".intent.json")
				e := s.evidence(testID)
				e.StopOperationID = strings.Repeat("c", 32)
				if err := writeExclusiveAt(s.shutdown, testID+".intent.json", shutdownRecord{Version: 1, Phase: "intent", Evidence: e}); err != nil {
					t.Fatal(err)
				}
			}},
			{"wide-record", func(t *testing.T, s *sec90Shut) {
				if err := os.Chmod(filepath.Join(s.shutdownDir(), testID+".intent.json"), 0o644); err != nil {
					t.Fatal(err)
				}
			}},
		} {
			product, path := pair(t, c.name, c.prepare, record)
			if product == nil {
				t.Errorf("%s: accepted", c.name)
			}
			same(t, c.name, product, path)
			product, path = pair(t, c.name, c.prepare, drain)
			if product == nil {
				t.Errorf("drain %s: accepted", c.name)
			}
			same(t, "drain "+c.name, product, path)
		}
		// An unknown phase is ErrInvalid before any journal is touched.
		s := newSEC90ShutEmpty(t)
		if err := s.m.recordShutdown("complete", s.evidence(testID)); !errors.Is(err, ErrInvalid) {
			t.Errorf("unknown phase: %v", err)
		}
		if _, err := os.Lstat(s.shutdownDir()); !os.IsNotExist(err) {
			t.Errorf("an unknown phase created the journal: %v", err)
		}
	})
	t.Run("missing-workspace", func(t *testing.T) {
		for _, path := range []bool{false, true} {
			s := newSEC90ShutEmpty(t)
			s.m.p.Workspace = filepath.Join(s.ws(), "absent")
			if err := s.recordWith(path); !os.IsNotExist(err) {
				t.Errorf("path %v: record %v, want not found", path, err)
			}
			if err := s.drainWith(path); !os.IsNotExist(err) {
				t.Errorf("path %v: drain %v, want not found", path, err)
			}
		}
	})
	t.Run("workspace-forms", func(t *testing.T) {
		for _, form := range []string{"relative", "trailing-slash", "dot"} {
			var errs [2]error
			for i, path := range []bool{false, true} {
				s := newSEC90Shut(t)
				ws := s.ws()
				switch form {
				case "relative":
					ws = strings.TrimPrefix(ws, "/")
				case "trailing-slash":
					ws += "/"
				case "dot":
					ws = filepath.Join(ws, "..") + "/./" + filepath.Base(ws)
				}
				if path {
					errs[i] = sec90PathVerifyCompletedShutdownHistory(context.Background(), ws, nil)
				} else {
					errs[i] = verifyCompletedShutdownHistory(context.Background(), ws, nil)
				}
			}
			if (errs[0] == nil) != (errs[1] == nil) {
				t.Errorf("%s: %v, the path form %v", form, errs[0], errs[1])
			}
		}
	})
	// A workspace that is a symlink, named with a trailing slash: the path
	// form's lstat walk refused it; the pin cleans the name, so the slash
	// cannot make the open follow the link.
	t.Run("workspace-symlink-trailing-slash", func(t *testing.T) {
		for _, path := range []bool{false, true} {
			s := newSEC90Shut(t)
			link := s.ws() + "-link"
			if err := os.Symlink(s.ws(), link); err != nil {
				t.Fatal(err)
			}
			var err error
			if path {
				err = sec90PathVerifyCompletedShutdownHistory(context.Background(), link+"/", nil)
			} else {
				err = verifyCompletedShutdownHistory(context.Background(), link+"/", nil)
			}
			if !errors.Is(err, errUntrustedNamespace) {
				t.Errorf("path %v: %v, want errUntrustedNamespace", path, err)
			}
		}
	})
	t.Run("workspace-ancestor", func(t *testing.T) {
		for _, path := range []bool{false, true} {
			s := newSEC90Shut(t)
			parent := filepath.Dir(s.ws())
			if err := os.Chmod(parent, 0o720); err != nil {
				t.Fatal(err)
			}
			err := s.drainWith(path)
			os.Chmod(parent, 0o700)
			if !errors.Is(err, errUntrustedNamespace) {
				t.Errorf("path %v: drain below a group-writable ancestor: %v", path, err)
			}
		}
	})
	t.Run("canceled", func(t *testing.T) {
		for _, path := range []bool{false, true} {
			s := newSEC90Shut(t)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			var err error
			if path {
				err = sec90PathVerifyCompletedShutdownHistory(ctx, s.ws(), nil)
			} else {
				err = verifyCompletedShutdownHistory(ctx, s.ws(), nil)
			}
			if !errors.Is(err, context.Canceled) {
				t.Errorf("path %v: %v", path, err)
			}
		}
	})
	t.Run("stop-replay-unknown", func(t *testing.T) {
		for _, path := range []bool{false, true} {
			s := newSEC90Shut(t)
			var err error
			if path {
				_, err = sec90PathStopAuthorized(s.m, context.Background(), sec90ID(9690000), sec90ShutCommand, sec90StopOp(sec90ID(9690000)))
			} else {
				_, err = s.m.StopAuthorized(context.Background(), sec90ID(9690000), sec90ShutCommand, sec90StopOp(sec90ID(9690000)))
			}
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("path %v: %v", path, err)
			}
		}
	})
}

// SEC-90 slice 5c: the drain's listing is bounded as before: it reads 2048
// entries and refuses 2049. The 2049th entry is a validly named symlink, so
// only the bound refuses it as ErrRecoveryRequired whichever entries the
// directory lists first: a reader past the bound would fail with the
// kernel's ELOOP on it, and a narrower listing would miss a record of a
// complete start or read the symlink.
func TestSEC90Slice5cListingBound(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	s := newSEC90Shut(t)
	write := func(dir, name string, v any) {
		raw, err := json.Marshal(v)
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, name), raw, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(s.dir(), testID+".stopped.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stopped PersistentStatus
	if err = json.Unmarshal(raw, &stopped); err != nil {
		t.Fatal(err)
	}
	// 1023 more completed shutdowns, each with its own stop and request.
	for i := 1; i < persistentShutdownStarts; i++ {
		id := sec90ID(9800000 + i)
		q := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: sec90StopOp(id), StartOperationID: id, StartCommandSHA256: sec90ShutCommand, GuestBootID: stopped.GuestBootID, AgentEpoch: stopped.Shutdown.AgentEpoch}
		intent := s.evidence(id)
		request := intent
		request.AgentEpoch, request.RequestSHA256 = q.AgentEpoch, q.SHA256()
		write(s.shutdownDir(), id+".intent.json", shutdownRecord{Version: 1, Phase: "intent", Evidence: intent})
		write(s.shutdownDir(), id+".request.json", shutdownRecord{Version: 1, Phase: "request", Evidence: request})
		r := stopped
		r.OperationID = id
		proof := *stopped.Shutdown
		proof.StartOperationID, proof.StopOperationID, proof.RequestSHA256 = id, sec90StopOp(id), q.SHA256()
		r.Shutdown = &proof
		if !r.ValidObservation() {
			t.Fatal("invalid stopped fixture")
		}
		write(s.dir(), id+".stopped.json", r)
	}
	if n := len(sec90DirNames(t, s.shutdownDir())); n != persistentShutdownEntries {
		t.Fatalf("fixture holds %d entries", n)
	}
	if err := s.drain(); err != nil {
		t.Fatalf("%d entries: %v", persistentShutdownEntries, err)
	}
	extra := filepath.Join(s.shutdownDir(), sec90ID(9899999)+".intent.json")
	if err := os.Symlink("missing", extra); err != nil {
		t.Fatal(err)
	}
	if err := s.drain(); !errors.Is(err, ErrRecoveryRequired) {
		t.Errorf("%d entries: %v, want ErrRecoveryRequired", persistentShutdownEntries+1, err)
	}
}

// SEC-90 slice 5c: every operation closes the descriptors it opens. The
// garbage collector is off while descriptors are counted, so an *os.File
// left to its finalizer counts as a leak.
func TestSEC90Slice5cClosesDescriptors(t *testing.T) {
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
	for _, op := range sec90Slice5cOps() {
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
				target := dir
				if which == "workspace" {
					target = ws
				}
				if err := os.Chmod(target, 0o720); err != nil {
					t.Fatal(err)
				}
				defer os.Chmod(target, 0o700)
				count(t, run, true)
			})
		}
	}
	// A refusal after a terminal journal was opened closes it: the second
	// start's terminal does not match its checkpoint history.
	t.Run("drain-refused-after-terminals", func(t *testing.T) {
		s := newSEC90Shut(t)
		other := sec90ID(9690001)
		s.plant(t, other)
		if err := s.stopAuthorized(other, false); err != nil {
			t.Fatal(err)
		}
		h := s.resumed(t)
		h.Operations[other] = CheckpointDrainedOperation{}
		count(t, func() error { return s.drainResumedWith(h, false) }, true)
	})
	// A record whose workspace barrier fails closes the journal it opened.
	t.Run("record/refused-workspace-barrier", func(t *testing.T) {
		s := newSEC90Shut(t)
		label := "dir:" + filepath.Base(s.ws())
		durableHook = func(op durableOp) error {
			if op.Kind == "dirfsync" && op.Label == label && !op.Done {
				return syscall.EIO
			}
			return nil
		}
		defer func() { durableHook = nil }()
		count(t, s.record, true)
	})
	// The first record creates the journal and opens it: each call gets a
	// workspace without one.
	t.Run("record-first", func(t *testing.T) {
		var shuts []*sec90Shut
		for range 21 {
			shuts = append(shuts, newSEC90ShutEmpty(t))
		}
		if err := shuts[20].record(); err != nil {
			t.Fatal(err)
		}
		n := 0
		count(t, func() error { err := shuts[n].record(); n++; return err }, false)
	})
}

// SEC-90 slice 5c: crash consistency is unchanged. Each writer and its path
// form (the base's code, sec90_slice5c_path_forms_linux_test.go) run on
// identical fixtures; their durable traces (every create, write, fsync,
// directory fsync and unlink, the directory each acts on, and the tree when
// it runs) must be equal. The readers make no durable operation but the
// record's own read barriers, as before.
func TestSEC90Slice5cBarriersMatchPathForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	rows := []struct {
		name string
		run  func(t *testing.T, path bool) (string, func() error)
	}{
		{"record-first", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90ShutEmpty(t)
			return s.ws(), func() error { return s.recordWith(path) }
		}},
		{"record-next", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Shut(t)
			e := s.evidence(sec90ID(9700001))
			return s.ws(), func() error {
				if path {
					return sec90PathRecordShutdown(s.m, "intent", e)
				}
				return s.m.recordShutdown("intent", e)
			}
		}},
		{"record-replay", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Shut(t)
			return s.ws(), func() error { return s.recordWith(path) }
		}},
		{"record-fallback", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Shut(t)
			e := s.evidence(testID)
			e.ProcessExited, e.Forced, e.Outcome = true, true, "forced_termination"
			return s.ws(), func() error {
				if path {
					return sec90PathRecordShutdown(s.m, "fallback", e)
				}
				return s.m.recordShutdown("fallback", e)
			}
		}},
		{"stop-authorized-first", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90ShutEmpty(t)
			s.plant(t, testID)
			return s.ws(), func() error { return s.stopAuthorized(testID, path) }
		}},
		{"stop-authorized-next", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Shut(t)
			id := sec90ID(9600001)
			s.plant(t, id)
			return s.ws(), func() error { return s.stopAuthorized(id, path) }
		}},
		// An interrupted stop left its shutdown intent: the retry replays
		// it.
		{"stop-authorized-resume", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Shut(t)
			id := sec90ID(9600001)
			s.plant(t, id)
			if err := writeExclusiveAt(s.shutdown, id+".intent.json", shutdownRecord{Version: 1, Phase: "intent", Evidence: s.evidence(id)}); err != nil {
				t.Fatal(err)
			}
			return s.ws(), func() error { return s.stopAuthorized(id, path) }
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
		name string
		read func(s *sec90Shut, path bool) error
	}{
		{"drain", (*sec90Shut).drainWith},
		{"stop-replay", (*sec90Shut).stopReplayWith},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, path := range []bool{false, true} {
				s := newSEC90Shut(t)
				if trace := sec90Slice4Trace(t, s.ws(), func() error { return c.read(s, path) }); len(trace) != 0 {
					t.Errorf("path %v: made durable operations %+v", path, trace)
				}
			}
		})
	}
	// The shutdown journal's first record, exactly: the workspace entry
	// after the mkdir and the check, then the exclusive record and its
	// barriers.
	t.Run("record-first-exact", func(t *testing.T) {
		s := newSEC90ShutEmpty(t)
		trace := sec90Slice4Trace(t, s.ws(), func() error { return s.record() })
		var got []string
		for _, op := range trace {
			got = append(got, op.kind+" "+op.label+" "+op.at)
		}
		in := testID + ".intent.json"
		ws := filepath.Base(s.ws())
		d := persistentShutdownFamily
		want := []string{"dirfsync dir:" + ws + " .", "create exclusive:" + in + " ", "write exclusive:" + in + " " + d + "/" + in, "fsync exclusive:" + in + " " + d + "/" + in, "dirfsync dir:" + d + " " + d}
		if !slices.Equal(got, want) {
			t.Errorf("first record trace %q, want %q", got, want)
		}
	})
}

// sec90Slice5cGuardRules are slice 5c's: the shutdown journal and the
// terminal journals the drain reads.
func sec90Slice5cGuardRules() sec90GuardRules {
	return sec90GuardRules{
		journals:          map[string]string{"persistentShutdownFamily": persistentShutdownFamily, "persistentJournalName": persistentJournalName, "checkpointJournalName": checkpointJournalName},
		descriptorJournal: map[string]bool{"openPersistentJournal": true, "mkdirJournalAt": true, "openShutdownDrainJournal": true},
		workspaceCallees:  map[string]bool{"pinPersistentWorkspace": true, "pinShutdownDrainWorkspace": true, "checkpointLifecycleFence": true, "checkpointStopFence": true},
		// pinShutdownDrainWorkspace checks the ancestors by path as trusted
		// did and opens the workspace without following a final symlink.
		extraWorkspaceCallees: map[string]map[string]bool{"pinShutdownDrainWorkspace": {"filepath.Clean": true}},
		allowedBanned:         map[string]map[string]bool{"pinShutdownDrainWorkspace": {"trusted": true, "openJournalRoot": true}},
	}
}

// SEC-90 slice 5c: the slice's functions use no path primitive of the
// journals: no record is created, read, checked or fsynced, and no journal
// created, checked or listed, by path, none takes a path primitive as a
// value or through a renamed import, and none reads through a wrapper that
// pins the workspace again by path (the 5b guard, with this slice's
// journals and helpers).
func TestSEC90Slice5cJournalPathPrimitivesGuard(t *testing.T) {
	funcs := map[string]map[string]bool{
		// StopAuthorized: the manager's and the fleet's.
		"persistent_shutdown.go":         {"recordShutdown": true, "StopAuthorized": true},
		"persistent_shutdown_drain.go":   {"verifyCompletedShutdownHistory": true},
		"persistent_shutdown_journal.go": {"shutdownJournal": true, "pinShutdownDrainWorkspace": true, "openShutdownDrainJournal": true, "checkShutdownDrainDirectory": true},
	}
	want := 2 + 1 + 4 + 1
	fset := token.NewFileSet()
	seen := 0
	for file, names := range funcs {
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		found, bad := sec90JournalGuardViolations(fset, f, names, sec90Slice5cGuardRules())
		seen += found
		for _, b := range bad {
			t.Error(b)
		}
	}
	if seen != want {
		t.Fatalf("found %d of the %d guarded functions: the table is stale", seen, want)
	}
}

// SEC-90 slice 5c: the guard rejects the bypasses of the slice's functions:
// a path primitive taken as a value, the journal pinned again by a helper of
// another file, the workspace given to a helper outside the guarded
// functions, a journal path built from a literal or split across literals,
// a re-pinning reader as a method value, a record read by path, an *at
// system call (a descriptor open without openat2's resolution rules, a path
// mkdir through AT_FDCWD), and a renamed import.
func TestSEC90Slice5cJournalPathPrimitivesGuardRejectsBypasses(t *testing.T) {
	const header = "package hostruntime\n\nimport (\n\t\"os\"\n\t\"path/filepath\"\n\n\t\"golang.org/x/sys/unix\"\n)\n\nvar _ = os.Getpid\nvar _ = filepath.Join\nvar _ = unix.Getpid\n\n"
	names := map[string]bool{"recordShutdown": true, "StopAuthorized": true, "verifyCompletedShutdownHistory": true}
	for _, c := range []struct{ name, src string }{
		{"function value", `func (m *PersistentManager) recordShutdown() error {
	write := writeExclusive
	return write(filepath.Join(m.p.Workspace, persistentShutdownFamily), "x.intent.json", nil)
}`},
		{"helper of another file", `func (m *PersistentManager) recordShutdown() error {
	dir, e := createTrustedJournalAt(m.p.Workspace, persistentShutdownFamily)
	if e != nil {
		return e
	}
	return writeExclusiveAt(dir, "x.intent.json", nil)
}`},
		{"unguarded helper given the workspace", `func verifyCompletedShutdownHistory(workspace string) error {
	return shutdownRecordsByPath(workspace)
}`},
		{"journal path built from a literal", `func (m *PersistentManager) recordShutdown() error {
	dir := "persistent-shutdown"
	return writeExclusiveAt(nil, dir, nil)
}`},
		{"method value of a re-pinning reader", `func (m *PersistentManager) StopAuthorized() error {
	read := m.history
	_, e := read()
	return e
}`},
		{"record read by path", `func verifyCompletedShutdownHistory(root *os.File, name string) error {
	var r shutdownRecord
	return execRead(name, &r)
}`},
		{"terminal journal opened by its path", `func verifyCompletedShutdownHistory(root *os.File, dir string) error {
	_, e := openTrustedRoot(dir)
	return e
}`},
		{"journal name split across literals", `func (m *PersistentManager) recordShutdown() error {
	return writeExclusiveAt(nil, "persistent-"+"shutdown/x.intent.json", nil)
}`},
		{"descriptor open without openat2's resolution", `func (m *PersistentManager) recordShutdown(root *os.File, name string) error {
	_, e := unix.Openat(int(root.Fd()), name, unix.O_RDONLY, 0)
	return e
}`},
		{"path mkdir through AT_FDCWD", `func (m *PersistentManager) recordShutdown(dir string) error {
	return unix.Mkdirat(unix.AT_FDCWD, dir, 0o700)
}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "bypass.go", header+c.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			found, bad := sec90JournalGuardViolations(fset, f, names, sec90Slice5cGuardRules())
			if found != 1 || len(bad) == 0 {
				t.Fatalf("guard accepted the bypass (%d functions found)", found)
			}
		})
	}
	t.Run("renamed import", func(t *testing.T) {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "bypass.go", "package hostruntime\n\nimport sys \"golang.org/x/sys/unix\"\n\nfunc recordShutdown() { sys.Mkdir(\"x\", 0) }\n", parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if _, bad := sec90JournalGuardViolations(fset, f, map[string]bool{"recordShutdown": true}, sec90Slice5cGuardRules()); len(bad) == 0 {
			t.Fatal("guard accepted a renamed unix import")
		}
	})
}

// SEC-90 slice 5c: a shutdown journal exchanged with a relative symlink that
// stays beneath the workspace (RESOLVE_BENEATH alone would not refuse it) is
// never followed by the writer.
func TestSEC90ShutdownWritersRefuseSymlinkBeneathWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	s := newSEC90Shut(t)
	other := filepath.Join(s.ws(), persistentShutdownFamily+"-other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	alt := filepath.Join(s.ws(), "alt")
	if err := os.Symlink(persistentShutdownFamily+"-other", alt); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	n := 0
	if bad := hostpathtest.ExchangeLoop(t, s.shutdownDir(), alt, 2*time.Second, func() string {
		mu.Lock()
		defer mu.Unlock()
		n++
		var err error
		var id string
		if n%2 == 0 {
			id, err = s.stopNext()
			if err == nil {
				s.collect(id)
			}
		} else {
			id, err = s.recordNext()
			if err == nil {
				sec90Collect(s.shutdown, id+".intent.json")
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
}
