//go:build linux

package hostruntime

// SEC-90 slice 5a: the smoke operations journal and its fences act below
// descriptors. run, fence, lookup, laneJournalClean, legacyQualification and
// pruneQualificationHistory pin the workspace once, check it on its
// descriptor, open the operations journal below it with openat2, check it on
// its descriptor, and list, read, create, remove and fsync below it; the
// prune also reads and edits the network pool below one checked descriptor.
// The writers race in writer mode and the readers in reader mode; each
// operation is checked with the opened directory (or the pinned workspace)
// moved away inside the call (operationsJournalOpenedHook), on its
// descriptor checks, with a descriptor count with the garbage collector
// off, and its durable trace is compared with its path form's
// (sec90_slice5_path_forms_linux_test.go).

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// sec90Smoke is a smoke profile whose workspace is a hostpathtest root, with
// one completed operation (testID) and one fence (sec90SmokeFenced) in its
// journal, and a genuine descriptor of the journal for collecting what a
// race's writer published.
type sec90Smoke struct {
	p       Profile
	f       *fakeRunner
	journal *os.File
	n       int
}

var sec90SmokeFenced = sec90ID(9000000)

// newSEC90SmokeEmpty is a smoke profile whose workspace has no journal yet.
func newSEC90SmokeEmpty(t *testing.T) *sec90Smoke {
	t.Helper()
	p, f := fixture(t)
	p.Workspace = hostpathtest.NewRoot(t)
	return &sec90Smoke{p: p, f: f}
}

func newSEC90Smoke(t *testing.T) *sec90Smoke {
	t.Helper()
	s := newSEC90SmokeEmpty(t)
	if _, err := s.run(testID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.fence(sec90SmokeFenced); err != nil {
		t.Fatal(err)
	}
	s.journal = sec90Genuine(t, s.dir())
	return s
}

func (s *sec90Smoke) dir() string { return filepath.Join(s.p.Workspace, operationsJournalName) }

func (s *sec90Smoke) run(id string) (Receipt, error) {
	return run(context.Background(), s.p, id, s.f, fixedGeneration)
}

func (s *sec90Smoke) fence(id string) (FenceReceipt, error) {
	return fence(context.Background(), s.p, id, noFenceResidue)
}

// replay runs the completed operation again: it must return its receipt
// without a launch.
func (s *sec90Smoke) replay() error {
	calls := s.f.calls
	r, err := s.run(testID)
	if err == nil && (r.OperationID != testID || s.f.calls != calls) {
		return fmt.Errorf("replay %+v relaunched %d", r, s.f.calls-calls)
	}
	return err
}

func (s *sec90Smoke) lookup() error {
	r, err := lookup(context.Background(), s.p, testID)
	if err == nil && r.OperationID != testID {
		return fmt.Errorf("lookup %+v", r)
	}
	return err
}

func (s *sec90Smoke) fenceReplay() error {
	f, err := s.fence(sec90SmokeFenced)
	if err == nil && f.OperationID != sec90SmokeFenced {
		return fmt.Errorf("fence %+v", f)
	}
	return err
}

func (s *sec90Smoke) laneClean() error { return laneJournalClean(context.Background(), s.p) }

func (s *sec90Smoke) legacy() error {
	f := &PersistentFleet{p: s.p, ctx: context.Background()}
	r, err := f.legacyQualification(testID)
	if err == nil && (r == nil || r.OperationID != testID) {
		return fmt.Errorf("legacy %+v", r)
	}
	return err
}

// next runs a new operation; nextFence fences a new one.
func (s *sec90Smoke) next() (string, error) {
	s.n++
	id := sec90ID(9100000 + s.n)
	_, err := s.run(id)
	return id, err
}

func (s *sec90Smoke) nextFence() (string, error) {
	s.n++
	id := sec90ID(9200000 + s.n)
	_, err := s.fence(id)
	return id, err
}

// sec90Prune is a qualification lane whose journal holds the 16 newest
// operations the prune always keeps, with a genuine descriptor of the lane
// journal for planting victims.
type sec90Prune struct {
	h       *qualHistoryFixture
	journal *os.File
	now     time.Time
	n       int
}

func newSEC90Prune(t *testing.T) *sec90Prune {
	t.Helper()
	h := newQualHistoryFixture(t)
	now := time.Now().UTC()
	for i := range qualificationHistoryRetainNewest {
		h.op(t, retentionID(i), now.Add(-time.Hour+time.Duration(i)*time.Minute), false)
	}
	return &sec90Prune{h: h, journal: sec90Genuine(t, h.journal), now: now}
}

// plant publishes a settled lane operation past the minimum age below the
// genuine journal, and returns its ID: the next prune's victim.
func (p *sec90Prune) plant() (string, error) {
	p.n++
	id := sec90ID(8000000 + p.n)
	r := p.h.receipt(id, p.now.Add(-48*time.Hour+time.Duration(p.n)*time.Second))
	err := writeExclusiveAt(p.journal, id+".intent.json", intent{GenerationSHA256: r.GenerationSHA256, OperationID: id, ProfileSHA256: r.ProfileSHA256, StartedAt: r.StartedAt})
	if err == nil {
		err = writeExclusiveAt(p.journal, id+".receipt.json", r)
	}
	return id, err
}

// plantPool is plant with a released qualification allocation in the pool.
func (p *sec90Prune) plantPool(t *testing.T) string {
	t.Helper()
	id, err := p.plant()
	if err != nil {
		t.Fatal(err)
	}
	p.h.allocation(t, historyClaim(id, "ac-qualification-"+id, 1, p.now.Add(-49*time.Hour)), true)
	return id
}

func (p *sec90Prune) prune() (int, error) {
	return pruneQualificationHistory(context.Background(), Profile{Workspace: p.h.lane}, nil, p.h.r.root, "", p.now)
}

// batch plants a victim (unless a refused prune left the last one) and
// prunes it: a repeatable writer.
func (p *sec90Prune) batch(pending *bool) error {
	if !*pending {
		if _, err := p.plant(); err != nil {
			return err
		}
		*pending = true
	}
	n, err := p.prune()
	if err == nil {
		if n < 2 {
			return fmt.Errorf("pruned %d records", n)
		}
		*pending = false
	}
	return err
}

func sec90Slice5Writers() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "smoke-run", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			s := newSEC90Smoke(t)
			return hostpathtest.Record{Root: s.p.Workspace, Target: filepath.Join(s.dir(), testID+".receipt.json"), Refused: sec65Recovery, Writes: true, Read: func() error {
				id := sec90ID(9100000 + s.n + 1)
				defer sec90Collect(s.journal, id+".intent.json", id+".receipt.json")
				_, err := s.next()
				return err
			}}
		}},
		{Name: "smoke-fence", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			s := newSEC90Smoke(t)
			return hostpathtest.Record{Root: s.p.Workspace, Target: filepath.Join(s.dir(), sec90SmokeFenced+".fence.json"), Refused: sec65Recovery, Writes: true, Read: func() error {
				id := sec90ID(9200000 + s.n + 1)
				defer sec90Collect(s.journal, id+".fence.json")
				_, err := s.nextFence()
				return err
			}}
		}},
		// The prune pins the lane workspace by path: it is the race root.
		{Name: "qualification-history-prune", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			p := newSEC90Prune(t)
			pending := false
			return hostpathtest.Record{Root: p.h.lane, Target: filepath.Join(p.h.journal, retentionID(0)+".receipt.json"), Refused: sec65Recovery, Writes: true, Read: func() error { return p.batch(&pending) }}
		}},
	}
}

func sec90Slice5Readers() []hostpathtest.Reader {
	smoke := func(read func(s *sec90Smoke) error) func(t *testing.T) hostpathtest.Record {
		return func(t *testing.T) hostpathtest.Record {
			s := newSEC90Smoke(t)
			return hostpathtest.Record{Root: s.p.Workspace, Target: filepath.Join(s.dir(), testID+".receipt.json"), Refused: sec65Recovery, Read: func() error { return read(s) }}
		}
	}
	return []hostpathtest.Reader{
		{Name: "smoke-replay", NeedsRoot: true, Build: smoke((*sec90Smoke).replay)},
		{Name: "smoke-lookup", NeedsRoot: true, Build: smoke((*sec90Smoke).lookup)},
		{Name: "smoke-fence-replay", NeedsRoot: true, Build: smoke((*sec90Smoke).fenceReplay)},
		{Name: "lane-journal-clean", NeedsRoot: true, Build: smoke((*sec90Smoke).laneClean)},
		{Name: "legacy-qualification", NeedsRoot: true, Build: smoke((*sec90Smoke).legacy)},
	}
}

// No slice 5a writer or reader is a known loser: each pins its workspace
// once and acts below it.
func TestSEC90AncestorAndRootRacesAgainstOperationsJournalWriters(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice5Writers(), nil)
}

func TestSEC90AncestorAndRootRacesAgainstOperationsJournalReaders(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice5Readers(), nil)
}

// sec90OnOperationsOpen installs operationsJournalOpenedHook: the first time
// a product call opens the directory named opened, the directory move is
// renamed to move+"-opened" and, when build is set, build makes a new tree
// at move from the moved one. It returns the moved path.
func sec90OnOperationsOpen(t *testing.T, opened, move string, build func(moved string)) string {
	t.Helper()
	moved := move + "-opened"
	var once sync.Once
	operationsJournalOpenedHook = func(d *os.File) {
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
	t.Cleanup(func() { operationsJournalOpenedHook = nil })
	return moved
}

// sec90Holds fails unless dir holds exactly the names want and lacks none
// of absent (want nil: only absent is checked).
func sec90Holds(t *testing.T, dir string, want []string, absent ...string) {
	t.Helper()
	names := sec90DirNames(t, dir)
	if want != nil && !slices.Equal(names, slices.Sorted(slices.Values(want))) {
		t.Errorf("%s holds %v, want %v", dir, names, want)
	}
	for _, n := range absent {
		if slices.Contains(names, n) {
			t.Errorf("%s still holds %s", dir, n)
		}
	}
}

// SEC-90 slice 5a: every operation acts below the directory it opened. The
// opened journal or pool (or the pinned workspace) is moved away inside the
// call; a copy takes its path ("replaced": its records are not records
// where a read by path would notice, or identical where a write by path
// would change them) or nothing does ("missing"). The operation must
// succeed, change only the moved tree, leave the tree at the path as it
// was, and make no barrier on it.
func TestSEC90Slice5ActsBelowOpenedDirectory(t *testing.T) {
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
	completed := []string{testID + ".intent.json", testID + ".receipt.json", sec90SmokeFenced + ".fence.json"}
	smokeReader := func(name string, read func(s *sec90Smoke) error) moveCase {
		return moveCase{name, both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Smoke(t)
			return func() error { return read(s) }, s.dir(), s.dir(), completed, func(t *testing.T, moved string) { sec90Holds(t, moved, completed) }
		}}
	}
	// The workspace moves when it is pinned; the copy at its path holds
	// records that are not records.
	smokeWorkspace := func(name string, read func(s *sec90Smoke) error) moveCase {
		return moveCase{name, replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Smoke(t)
			var garbage []string
			for _, n := range completed {
				garbage = append(garbage, filepath.Join(operationsJournalName, n))
			}
			return func() error { return read(s) }, s.p.Workspace, s.p.Workspace, garbage, func(t *testing.T, moved string) {
				sec90Holds(t, filepath.Join(moved, operationsJournalName), completed)
			}
		}}
	}
	cases := []moveCase{
		{"run-new", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Smoke(t)
			id := sec90ID(9100000 + 1)
			return func() error { _, err := s.next(); return err }, s.dir(), s.dir(), nil, func(t *testing.T, moved string) {
				sec90Holds(t, moved, append(slices.Clone(completed), id+".intent.json", id+".receipt.json"))
			}
		}},
		// The workspace moves when run pins it, before the journal exists:
		// the journal is created, and its entry made durable, below the
		// pinned workspace.
		{"run-first-workspace", replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90SmokeEmpty(t)
			return func() error { _, err := s.run(testID); return err }, s.p.Workspace, s.p.Workspace, nil, func(t *testing.T, moved string) {
				sec90Holds(t, filepath.Join(moved, operationsJournalName), []string{testID + ".intent.json", testID + ".receipt.json"})
			}
		}},
		{"run-next-workspace", replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Smoke(t)
			id := sec90ID(9100000 + 1)
			return func() error { _, err := s.next(); return err }, s.p.Workspace, s.p.Workspace, nil, func(t *testing.T, moved string) {
				sec90Holds(t, filepath.Join(moved, operationsJournalName), append(slices.Clone(completed), id+".intent.json", id+".receipt.json"))
			}
		}},
		smokeReader("run-replay", (*sec90Smoke).replay),
		smokeWorkspace("run-replay-workspace", (*sec90Smoke).replay),
		{"fence-new", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90Smoke(t)
			id := sec90ID(9200000 + 1)
			return func() error { _, err := s.nextFence(); return err }, s.dir(), s.dir(), nil, func(t *testing.T, moved string) {
				sec90Holds(t, moved, append(slices.Clone(completed), id+".fence.json"))
			}
		}},
		{"fence-first-workspace", replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			s := newSEC90SmokeEmpty(t)
			return func() error { _, err := s.fence(sec90SmokeFenced); return err }, s.p.Workspace, s.p.Workspace, nil, func(t *testing.T, moved string) {
				sec90Holds(t, filepath.Join(moved, operationsJournalName), []string{sec90SmokeFenced + ".fence.json"})
			}
		}},
		smokeReader("fence-replay", (*sec90Smoke).fenceReplay),
		smokeWorkspace("fence-replay-workspace", (*sec90Smoke).fenceReplay),
		smokeReader("lookup", (*sec90Smoke).lookup),
		smokeWorkspace("lookup-workspace", (*sec90Smoke).lookup),
		smokeReader("lane-journal-clean", (*sec90Smoke).laneClean),
		smokeWorkspace("lane-journal-clean-workspace", (*sec90Smoke).laneClean),
		smokeReader("legacy-qualification", (*sec90Smoke).legacy),
		smokeWorkspace("legacy-qualification-workspace", (*sec90Smoke).legacy),
		{"prune-journal", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			p := newSEC90Prune(t)
			id, err := p.plant()
			if err != nil {
				t.Fatal(err)
			}
			return func() error { _, err := p.prune(); return err }, p.h.journal, p.h.journal, nil, func(t *testing.T, moved string) {
				sec90Holds(t, moved, nil, id+".intent.json", id+".receipt.json")
				if n := len(sec90DirNames(t, moved)); n != 2*qualificationHistoryRetainNewest {
					t.Errorf("the opened journal holds %d records", n)
				}
			}
		}},
		{"prune-pool", both, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			p := newSEC90Prune(t)
			id := p.plantPool(t)
			return func() error { _, err := p.prune(); return err }, p.h.pool, p.h.pool, nil, func(t *testing.T, moved string) {
				sec90Holds(t, moved, []string{})
				sec90Holds(t, p.h.journal, nil, id+".intent.json", id+".receipt.json")
			}
		}},
		// The network workspace moves when the prune pins it (after the lane
		// journal was read): the pool is opened, read and edited below the
		// pinned network workspace.
		{"prune-network-workspace", replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			p := newSEC90Prune(t)
			id := p.plantPool(t)
			return func() error { _, err := p.prune(); return err }, p.h.r.root, p.h.r.root, nil, func(t *testing.T, moved string) {
				sec90Holds(t, filepath.Join(moved, "persistent-network"), []string{})
				sec90Holds(t, filepath.Join(moved, "qualification", operationsJournalName), nil, id+".intent.json", id+".receipt.json")
			}
		}},
		{"prune-workspace", replaced, func(t *testing.T) (func() error, string, string, []string, func(*testing.T, string)) {
			p := newSEC90Prune(t)
			id, err := p.plant()
			if err != nil {
				t.Fatal(err)
			}
			return func() error { _, err := p.prune(); return err }, p.h.lane, p.h.lane, nil, func(t *testing.T, moved string) {
				sec90Holds(t, filepath.Join(moved, operationsJournalName), nil, id+".intent.json", id+".receipt.json")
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
				moved := sec90OnOperationsOpen(t, opened, move, func(moved string) {
					if phase == "replaced" {
						sec90CopyTree(t, moved, move, garbage...)
						copied = sec90Tree(t, move)
					}
					hooked.Store(true)
				})
				if err := sec90NoBarrierAfter(t, move, &hooked, run); err != nil {
					t.Fatalf("operation: %v", err)
				}
				operationsJournalOpenedHook = nil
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

// sec90NoBarrierAfter is sec90NoBarrierAt counting only the barriers made
// once moved is set: a barrier at the path before the directory moved (the
// prune reads the lane journal before it pins the network workspace above
// it) is where it belonged.
func sec90NoBarrierAfter(t *testing.T, path string, moved *atomic.Bool, run func() error) error {
	t.Helper()
	var mu sync.Mutex
	var bad []string
	durableHook = func(op durableOp) error {
		if !op.Done || op.FD < 0 || !moved.Load() {
			return nil
		}
		target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", op.FD))
		if err == nil && (target == path || strings.HasPrefix(target, path+"/")) {
			mu.Lock()
			bad = append(bad, op.Kind+" "+op.Label+" on "+target)
			mu.Unlock()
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

// sec90Slice5Ops are the slice's operations with the directories they
// check: the workspace they pin and the journal (or pool) they open.
type sec90Slice5Op struct {
	name string
	// build returns the pinned workspace, the opened directory and a
	// repeatable call of the operation.
	build func(t *testing.T) (workspace, dir string, run func() error)
}

func sec90Slice5Ops() []sec90Slice5Op {
	smoke := func(read func(s *sec90Smoke) error) func(t *testing.T) (string, string, func() error) {
		return func(t *testing.T) (string, string, func() error) {
			s := newSEC90Smoke(t)
			return s.p.Workspace, s.dir(), func() error { return read(s) }
		}
	}
	return []sec90Slice5Op{
		{"run", smoke(func(s *sec90Smoke) error { _, err := s.next(); return err })},
		{"run-replay", smoke((*sec90Smoke).replay)},
		{"fence", smoke(func(s *sec90Smoke) error { _, err := s.nextFence(); return err })},
		{"fence-replay", smoke((*sec90Smoke).fenceReplay)},
		{"lookup", smoke((*sec90Smoke).lookup)},
		{"lane-journal-clean", smoke((*sec90Smoke).laneClean)},
		{"legacy-qualification", smoke((*sec90Smoke).legacy)},
		// The prune's first call removes the planted victim; later calls read
		// the journal and the pool and remove nothing, so a refused call can
		// be compared with the tree it found.
		{"prune", func(t *testing.T) (string, string, func() error) {
			p := newSEC90Prune(t)
			p.plantPool(t)
			return p.h.lane, p.h.journal, func() error { _, err := p.prune(); return err }
		}},
	}
}

// sec90Typed reports whether err is one of the slice's typed refusals.
func sec90Typed(err error) bool {
	return errors.Is(err, ErrRecoveryRequired) || errors.Is(err, errUntrustedNamespace) || errors.Is(err, ErrInvalid)
}

// SEC-90 slice 5a: every operation checks the pinned workspace on its
// descriptor with trusted's rule (root-owned, not group- or other-writable)
// and the journal as scanJournal checked it by
// path (the helper's user, mode 0700). A refused operation leaves both
// directories as they were, and the restored tree works again.
func TestSEC90Slice5ChecksOnDescriptor(t *testing.T) {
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
		{false, 0o750, 0}, {false, 0o711, 0}, {false, 0o770, 0}, {false, 0o700, 1000},
	}
	for _, op := range sec90Slice5Ops() {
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
				if err := os.Chmod(target, c.mode); err != nil {
					t.Fatal(err)
				}
				if err := os.Chown(target, c.owner, c.owner); err != nil {
					t.Fatal(err)
				}
				before := sec90Tree(t, ws)
				err := run()
				after := sec90Tree(t, ws)
				if e := os.Chmod(target, 0o700); e != nil {
					t.Fatal(e)
				}
				if e := os.Chown(target, 0, 0); e != nil {
					t.Fatal(e)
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
	// The prune also requires exactly mode 0700 of the journal and the pool
	// (no setgid or sticky bit), as it always did.
	for _, name := range []string{"journal", "pool"} {
		t.Run("prune-"+name+"-setgid", func(t *testing.T) {
			p := newSEC90Prune(t)
			p.plantPool(t)
			dir := p.h.journal
			if name == "pool" {
				dir = p.h.pool
			}
			if err := os.Chmod(dir, 0o700|os.ModeSetgid); err != nil {
				t.Fatal(err)
			}
			before := sec90Tree(t, p.h.r.root)
			_, err := p.prune()
			if e := os.Chmod(dir, 0o700); e != nil {
				t.Fatal(e)
			}
			if !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("setgid %s: %v", name, err)
			}
			if after := sec90Tree(t, p.h.r.root); !maps.Equal(before, after) {
				t.Errorf("setgid %s: the refused prune changed the tree", name)
			}
		})
	}
}

// SEC-90 slice 5a: the checks are made on the descriptors, not repeated on
// the path. Right after the workspace is pinned (or the journal opened) it
// is moved away and made group-writable (group-readable), and a copy that passes every check
// takes its path: the operation refuses, and neither tree changes.
func TestSEC90Slice5ChecksPinnedDirectories(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, op := range sec90Slice5Ops() {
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
				// A workspace refuses group write, a journal any group bit.
				mode := os.FileMode(0o750)
				if which == "workspace" {
					mode = 0o720
				}
				var copied map[string]string
				moved := sec90OnOperationsOpen(t, target, target, func(moved string) {
					sec90CopyTree(t, moved, target)
					copied = sec90Tree(t, target)
					if err := os.Chmod(moved, mode); err != nil {
						t.Error(err)
					}
				})
				t.Cleanup(func() { os.Chmod(moved, 0o700) })
				var was map[string]string
				if which == "journal" {
					was = sec90Tree(t, dir)
				} else {
					was = sec90Tree(t, ws)
				}
				err := run()
				operationsJournalOpenedHook = nil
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

// SEC-90 slice 5a: the prune checks the pool directory it opened on its
// descriptor (as readPoolRecords checks it), and the network workspace it
// pinned. A pool moved away when it is opened and made group-readable, with
// a copy that passes every check at its path, is refused, and so is a
// group-readable network workspace; neither tree changes.
func TestSEC90Slice5PruneChecksPool(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	t.Run("pinned-pool", func(t *testing.T) {
		p := newSEC90Prune(t)
		p.plantPool(t)
		var copied map[string]string
		moved := sec90OnOperationsOpen(t, p.h.pool, p.h.pool, func(moved string) {
			sec90CopyTree(t, moved, p.h.pool)
			copied = sec90Tree(t, p.h.pool)
			if err := os.Chmod(moved, 0o750); err != nil {
				t.Error(err)
			}
		})
		t.Cleanup(func() { os.Chmod(moved, 0o700) })
		was, journal := sec90Tree(t, p.h.pool), sec90Tree(t, p.h.journal)
		_, err := p.prune()
		operationsJournalOpenedHook = nil
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("a prune below a group-readable pinned pool: %v", err)
		}
		if got := sec90Tree(t, p.h.pool); !maps.Equal(got, copied) {
			t.Errorf("the copy at the path changed:\n  was %v\n  now %v", copied, got)
		}
		if got := sec90Tree(t, moved); !maps.Equal(got, was) {
			t.Errorf("the pinned pool changed:\n  was %v\n  now %v", was, got)
		}
		if got := sec90Tree(t, p.h.journal); !maps.Equal(got, journal) {
			t.Errorf("the journal changed:\n  was %v\n  now %v", journal, got)
		}
	})
	// The network workspace is checked on the descriptor the prune pinned:
	// moved away when pinned and made group-readable, with a copy that
	// passes every check at its path, it is refused.
	t.Run("pinned-network-workspace", func(t *testing.T) {
		p := newSEC90Prune(t)
		p.plantPool(t)
		root := p.h.r.root
		var copied map[string]string
		moved := sec90OnOperationsOpen(t, root, root, func(moved string) {
			sec90CopyTree(t, moved, root)
			copied = sec90Tree(t, root)
			if err := os.Chmod(moved, 0o750); err != nil {
				t.Error(err)
			}
		})
		t.Cleanup(func() { os.Chmod(moved, 0o700) })
		pool := sec90Tree(t, p.h.pool)
		_, err := p.prune()
		operationsJournalOpenedHook = nil
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("a prune below a group-readable pinned network workspace: %v", err)
		}
		if got := sec90Tree(t, root); !maps.Equal(got, copied) {
			t.Errorf("the copy at the path changed:\n  was %v\n  now %v", copied, got)
		}
		if got := sec90Tree(t, filepath.Join(moved, "persistent-network")); !maps.Equal(got, pool) {
			t.Errorf("the pinned pool changed:\n  was %v\n  now %v", pool, got)
		}
	})
	t.Run("pool-foreign-owner", func(t *testing.T) {
		p := newSEC90Prune(t)
		p.plantPool(t)
		if err := os.Chown(p.h.pool, 1000, 1000); err != nil {
			t.Fatal(err)
		}
		before := sec90Tree(t, p.h.r.root)
		_, err := p.prune()
		if e := os.Chown(p.h.pool, 0, 0); e != nil {
			t.Fatal(e)
		}
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Errorf("a prune of a pool owned by another user: %v", err)
		}
		if after := sec90Tree(t, p.h.r.root); !maps.Equal(before, after) {
			t.Error("the refused prune changed the tree")
		}
	})
	t.Run("network-workspace", func(t *testing.T) {
		p := newSEC90Prune(t)
		p.plantPool(t)
		if err := os.Chmod(p.h.r.root, 0o750); err != nil {
			t.Fatal(err)
		}
		before := sec90Tree(t, p.h.r.root)
		_, err := p.prune()
		if e := os.Chmod(p.h.r.root, 0o700); e != nil {
			t.Fatal(e)
		}
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Errorf("a prune below a group-readable network workspace: %v", err)
		}
		if after := sec90Tree(t, p.h.r.root); !maps.Equal(before, after) {
			t.Error("the refused prune changed the tree")
		}
	})
}

// SEC-90 slice 5a: run acts in the workspace it locked. The workspace is
// moved away while run observes the host generation (after the lock, before
// the journal is opened) and a copy takes its path: the new operation is
// published in the locked workspace, and the copy is unchanged.
func TestSEC90Slice5RunActsBelowLockedWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	s := newSEC90Smoke(t)
	ws := s.p.Workspace
	moved := ws + "-locked"
	var once sync.Once
	var copied map[string]string
	observe := func(ctx context.Context, p Profile) (HostGeneration, error) {
		once.Do(func() {
			if err := os.Rename(ws, moved); err != nil {
				t.Error(err)
				return
			}
			sec90CopyTree(t, moved, ws)
			copied = sec90Tree(t, ws)
		})
		return fixedGeneration(ctx, p)
	}
	id := sec90ID(9100001)
	if err := sec90NoBarrierAt(t, ws, func() error { _, err := run(context.Background(), s.p, id, s.f, observe); return err }); err != nil {
		t.Fatal(err)
	}
	if got := sec90Tree(t, ws); !maps.Equal(got, copied) {
		t.Errorf("the copy at the path changed:\n  was %v\n  now %v", copied, got)
	}
	sec90Holds(t, filepath.Join(moved, operationsJournalName), []string{testID + ".intent.json", testID + ".receipt.json", sec90SmokeFenced + ".fence.json", id + ".intent.json", id + ".receipt.json"})
}

// SEC-90 slice 5a: the qualification history prune acts below the lane
// workspace it locked, not one it opens again by path. The locked workspace
// is moved away between the lock and the pin (operationsWorkspaceLockedHook)
// and a copy takes its path: the prune must remove its victim from the
// moved journal, leave the copy as it was and make no barrier on it.
func TestSEC90Slice5PruneActsBelowLockedWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	p := newSEC90Prune(t)
	id, err := p.plant()
	if err != nil {
		t.Fatal(err)
	}
	victims := []string{id + ".intent.json", id + ".receipt.json"}
	var want []string
	for _, name := range sec90DirNames(t, p.h.journal) {
		if !slices.Contains(victims, name) {
			want = append(want, name)
		}
	}
	lane := p.h.lane
	moved := lane + "-locked"
	var copied map[string]string
	operationsWorkspaceLockedHook = func() {
		if err := os.Rename(lane, moved); err != nil {
			t.Error(err)
			return
		}
		sec90CopyTree(t, moved, lane)
		copied = sec90Tree(t, lane)
	}
	defer func() { operationsWorkspaceLockedHook = nil }()
	var n int
	prune := func() error {
		var err error
		n, err = p.prune()
		return err
	}
	if err := sec90NoBarrierAt(t, lane, prune); err != nil {
		t.Fatal(err)
	}
	if n != len(victims) {
		t.Errorf("pruned %d records, want %d", n, len(victims))
	}
	if copied == nil {
		t.Fatal("the prune did not reach the seam between its lock and its pin")
	}
	if got := sec90Tree(t, lane); !maps.Equal(got, copied) {
		t.Errorf("the copy at the path changed:\n  was %v\n  now %v", copied, got)
	}
	sec90Holds(t, filepath.Join(moved, operationsJournalName), want, victims...)
}

// SEC-90 slice 5a: the lock-to-pin seam is test-only.
func TestSEC90OperationsWorkspaceLockedHookSeamIsOnlyInstalledByTests(t *testing.T) {
	sec90HookSeamOnlyInTests(t, "operationsWorkspaceLockedHook")
}

// SEC-90 slice 5a: fence and lookup act below the workspace they locked,
// not one they open again by path. The locked workspace is moved away
// between the lock and the pin (operationsWorkspaceLockedHook) and a copy
// with a record that is not one takes its path: the call must succeed
// below the moved journal, leave the copy as it was and make no barrier on
// it.
func TestSEC90Slice5FenceAndLookupActBelowLockedWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	fresh := sec90ID(9200002)
	for _, c := range []struct {
		name  string
		call  func(s *sec90Smoke) error
		added []string
	}{
		{"fence", func(s *sec90Smoke) error { _, err := s.fence(fresh); return err }, []string{fresh + ".fence.json"}},
		{"fence-replay", (*sec90Smoke).fenceReplay, nil},
		{"lookup", (*sec90Smoke).lookup, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSEC90Smoke(t)
			ws := s.p.Workspace
			moved := ws + "-locked"
			want := append(sec90DirNames(t, s.dir()), c.added...)
			var copied map[string]string
			operationsWorkspaceLockedHook = func() {
				if err := os.Rename(ws, moved); err != nil {
					t.Error(err)
					return
				}
				sec90CopyTree(t, moved, ws, filepath.Join(operationsJournalName, "garbage"))
				copied = sec90Tree(t, ws)
			}
			defer func() { operationsWorkspaceLockedHook = nil }()
			if err := sec90NoBarrierAt(t, ws, func() error { return c.call(s) }); err != nil {
				t.Fatal(err)
			}
			if copied == nil {
				t.Fatal("the call did not reach the seam between its lock and its pin")
			}
			if got := sec90Tree(t, ws); !maps.Equal(got, copied) {
				t.Errorf("the copy at the path changed:\n  was %v\n  now %v", copied, got)
			}
			sec90Holds(t, filepath.Join(moved, operationsJournalName), want)
		})
	}
}

// SEC-90 slice 5a: the readers keep their answers at the edges. A missing
// workspace has no journal; an operations journal that is a symlink or a
// file, or a workspace that is a symlink (which profile validation refuses
// anyway), is ErrRecoveryRequired, not the kernel's error; a cancelled scan
// returns the context's error; and the prune of a root without a pool
// directory still prunes its journal.
func TestSEC90Slice5ReaderEdges(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	legacy := func(s *sec90Smoke) (*Receipt, error) {
		return (&PersistentFleet{p: s.p, ctx: context.Background()}).legacyQualification(testID)
	}
	t.Run("missing-workspace", func(t *testing.T) {
		s := newSEC90SmokeEmpty(t)
		s.p.Workspace = filepath.Join(s.p.Workspace, "absent")
		if err := s.laneClean(); err != nil {
			t.Errorf("lane check: %v, want a clean lane", err)
		}
		if r, err := legacy(s); r != nil || err != nil {
			t.Errorf("legacy lookup: %v, %v, want no receipt", r, err)
		}
	})
	for _, c := range []struct {
		name  string
		plant func(t *testing.T, s *sec90Smoke)
	}{
		{"journal-symlink", func(t *testing.T, s *sec90Smoke) {
			target := filepath.Join(s.p.Workspace, "journal-real")
			if err := os.Rename(s.dir(), target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("journal-real", s.dir()); err != nil {
				t.Fatal(err)
			}
		}},
		{"journal-file", func(t *testing.T, s *sec90Smoke) {
			if err := os.RemoveAll(s.dir()); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(s.dir(), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"workspace-symlink", func(t *testing.T, s *sec90Smoke) {
			link := s.p.Workspace + "-link"
			if err := os.Symlink(s.p.Workspace, link); err != nil {
				t.Fatal(err)
			}
			s.p.Workspace = link
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSEC90Smoke(t)
			c.plant(t, s)
			if err := s.laneClean(); !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("lane check: %v, want ErrRecoveryRequired", err)
			}
			if _, err := legacy(s); !errors.Is(err, ErrRecoveryRequired) {
				t.Errorf("legacy lookup: %v, want ErrRecoveryRequired", err)
			}
		})
	}
	t.Run("cancelled-scan", func(t *testing.T) {
		s := newSEC90Smoke(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := scanJournal(ctx, s.dir(), false, false, smokeJournal); !errors.Is(err, context.Canceled) {
			t.Errorf("scan: %v, want context.Canceled", err)
		}
	})
	t.Run("prune-without-pool", func(t *testing.T) {
		p := newSEC90Prune(t)
		id, err := p.plant()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(p.h.pool); err != nil {
			t.Fatal(err)
		}
		if n, err := p.prune(); err != nil || n != 2 {
			t.Errorf("prune: %d, %v, want 2 records removed", n, err)
		}
		sec90Holds(t, p.h.journal, nil, id+".intent.json", id+".receipt.json")
	})
}

// SEC-90 slice 5a: every operation closes the descriptors it opens. The
// garbage collector is off while descriptors are counted, so an *os.File
// left to its finalizer counts as a leak.
func TestSEC90Slice5ClosesDescriptors(t *testing.T) {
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
	for _, op := range sec90Slice5Ops() {
		t.Run(op.name, func(t *testing.T) {
			_, _, run := op.build(t)
			if err := run(); err != nil {
				t.Fatal(err)
			}
			count(t, run, false)
		})
		// The refusals close what they opened too: the journal refused on
		// its descriptor, then the workspace.
		for _, which := range []string{"journal", "workspace"} {
			t.Run(op.name+"/refused-"+which, func(t *testing.T) {
				ws, dir, run := op.build(t)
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
	// The first fence creates the journal and opens it again: each call
	// gets a workspace without a journal.
	t.Run("fence-first", func(t *testing.T) {
		var smokes []*sec90Smoke
		for range 21 {
			smokes = append(smokes, newSEC90SmokeEmpty(t))
		}
		if _, err := smokes[20].fence(sec90SmokeFenced); err != nil {
			t.Fatal(err)
		}
		n := 0
		count(t, func() error { _, err := smokes[n].fence(sec90SmokeFenced); n++; return err }, false)
	})
	// A refused pool (or journal, by the prune's own mode check) closes
	// what the prune opened.
	for _, c := range []struct {
		name string
		mode os.FileMode
		dir  func(p *sec90Prune) string
	}{
		{"refused-pool", 0o750, func(p *sec90Prune) string { return p.h.pool }},
		{"refused-setgid-pool", 0o700 | os.ModeSetgid, func(p *sec90Prune) string { return p.h.pool }},
		{"refused-setgid-journal", 0o700 | os.ModeSetgid, func(p *sec90Prune) string { return p.h.journal }},
		{"refused-network", 0o750, func(p *sec90Prune) string { return p.h.r.root }},
	} {
		t.Run("prune/"+c.name, func(t *testing.T) {
			p := newSEC90Prune(t)
			if _, err := p.plant(); err != nil {
				t.Fatal(err)
			}
			dir := c.dir(p)
			if err := os.Chmod(dir, c.mode); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(dir, 0o700)
			count(t, func() error { _, err := p.prune(); return err }, true)
		})
	}
}

// SEC-90 slice 5a: crash consistency is unchanged. Each operation and its
// path form (the base's code, sec90_slice5_path_forms_linux_test.go) run on
// identical fixtures; their durable traces (every create, write, fsync,
// directory fsync and unlink, the directory each acts on, and the tree when
// it runs) must be equal.
func TestSEC90Slice5BarriersMatchPathForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	ctx := context.Background()
	runWith := func(s *sec90Smoke, id string, path bool) error {
		f := run
		if path {
			f = sec90PathRun
		}
		_, err := f(ctx, s.p, id, s.f, fixedGeneration)
		return err
	}
	fenceWith := func(s *sec90Smoke, id string, path bool) error {
		f := fence
		if path {
			f = sec90PathFence
		}
		_, err := f(ctx, s.p, id, noFenceResidue)
		return err
	}
	pruneWith := func(p *sec90Prune, path bool) error {
		f := pruneQualificationHistory
		if path {
			f = sec90PathPruneQualificationHistory
		}
		n, err := f(ctx, Profile{Workspace: p.h.lane}, nil, p.h.r.root, "", p.now)
		if err == nil && n == 0 {
			err = errors.New("nothing pruned")
		}
		return err
	}
	rows := []struct {
		name string
		run  func(t *testing.T, path bool) (string, func() error)
	}{
		{"run-first", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90SmokeEmpty(t)
			return s.p.Workspace, func() error { return runWith(s, testID, path) }
		}},
		{"run-next", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Smoke(t)
			return s.p.Workspace, func() error { return runWith(s, sec90ID(9100001), path) }
		}},
		{"run-replay", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Smoke(t)
			return s.p.Workspace, func() error { return runWith(s, testID, path) }
		}},
		{"fence-first", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90SmokeEmpty(t)
			return s.p.Workspace, func() error { return fenceWith(s, sec90SmokeFenced, path) }
		}},
		{"fence-next", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Smoke(t)
			return s.p.Workspace, func() error { return fenceWith(s, sec90ID(9200001), path) }
		}},
		{"fence-replay", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Smoke(t)
			return s.p.Workspace, func() error { return fenceWith(s, sec90SmokeFenced, path) }
		}},
		// A journal that holds one record (a sole fence) is still fsynced as
		// a directory after its scan.
		{"fence-replay-sole", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90SmokeEmpty(t)
			if _, err := s.fence(sec90SmokeFenced); err != nil {
				t.Fatal(err)
			}
			return s.p.Workspace, func() error { return fenceWith(s, sec90SmokeFenced, path) }
		}},
		{"lane-journal-clean", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Smoke(t)
			f := laneJournalClean
			if path {
				f = sec90PathLaneJournalClean
			}
			return s.p.Workspace, func() error { return f(ctx, s.p) }
		}},
		{"legacy-qualification", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Smoke(t)
			fl := &PersistentFleet{p: s.p, ctx: ctx}
			return s.p.Workspace, func() error {
				var err error
				if path {
					_, err = sec90PathLegacyQualification(fl, testID)
				} else {
					_, err = fl.legacyQualification(testID)
				}
				return err
			}
		}},
		{"prune-journal", func(t *testing.T, path bool) (string, func() error) {
			p := newSEC90Prune(t)
			if _, err := p.plant(); err != nil {
				t.Fatal(err)
			}
			if _, err := p.plant(); err != nil {
				t.Fatal(err)
			}
			return p.h.r.root, func() error { return pruneWith(p, path) }
		}},
		{"prune-pool", func(t *testing.T, path bool) (string, func() error) {
			p := newSEC90Prune(t)
			p.plantPool(t)
			p.plantPool(t)
			return p.h.r.root, func() error { return pruneWith(p, path) }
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
	// Lookup reads without barriers, as before.
	t.Run("lookup", func(t *testing.T) {
		for _, path := range []bool{false, true} {
			s := newSEC90Smoke(t)
			f := lookup
			if path {
				f = sec90PathLookup
			}
			if trace := sec90Slice4Trace(t, s.p.Workspace, func() error { _, err := f(ctx, s.p, testID); return err }); len(trace) != 0 {
				t.Errorf("path %v: lookup made durable operations %+v", path, trace)
			}
		}
	})
	// The journal's first publication, exactly: the workspace entry, then
	// the exclusive intent and the journal barrier.
	t.Run("run-first-exact", func(t *testing.T) {
		s := newSEC90SmokeEmpty(t)
		trace := sec90Slice4Trace(t, s.p.Workspace, func() error { _, err := s.run(testID); return err })
		var got []string
		for _, op := range trace {
			got = append(got, op.kind+" "+op.label+" "+op.at)
		}
		in, rc := testID+".intent.json", testID+".receipt.json"
		ws := filepath.Base(s.p.Workspace)
		want := []string{"dirfsync dir:" + ws + " .", "create exclusive:" + in + " ", "write exclusive:" + in + " operations/" + in, "fsync exclusive:" + in + " operations/" + in, "dirfsync dir:operations operations", "create exclusive:" + rc + " ", "write exclusive:" + rc + " operations/" + rc, "fsync exclusive:" + rc + " operations/" + rc, "dirfsync dir:operations operations"}
		if !slices.Equal(got, want) {
			t.Errorf("first run trace %q, want %q", got, want)
		}
	})
}

// SEC-90 slice 5a: operationsJournalOpenedHook is a test seam: declared once
// in a product file without a value, and never assigned or addressed by a
// product file.
func TestSEC90OperationsJournalHookSeamIsOnlyInstalledByTests(t *testing.T) {
	sec90HookSeamOnlyInTests(t, "operationsJournalOpenedHook")
}

// SEC-90 slice 5a: an operations journal exchanged with a relative symlink
// that stays beneath the workspace (RESOLVE_BENEATH alone would not refuse
// it) is never followed by run or fence.
func TestSEC90OperationsWritersRefuseSymlinkBeneathWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	s := newSEC90Smoke(t)
	other := filepath.Join(s.p.Workspace, "operations-other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	// Once exchanged, the link sits in the workspace and names its sibling.
	alt := filepath.Join(s.p.Workspace, "alt")
	if err := os.Symlink("operations-other", alt); err != nil {
		t.Fatal(err)
	}
	n := 0
	if bad := hostpathtest.ExchangeLoop(t, s.dir(), alt, 2*time.Second, func() string {
		n++
		var err error
		if n%2 == 0 {
			var id string
			id, err = s.next()
			sec90Collect(s.journal, id+".intent.json", id+".receipt.json")
		} else {
			var id string
			id, err = s.nextFence()
			sec90Collect(s.journal, id+".fence.json")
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

// SEC-90 slice 5a: the journal listing is bounded as before: 2048 entries
// are read, 2049 are refused, and an existing empty journal is refused
// unless the caller just created it.
func TestSEC90Slice5ListingBoundAndEmptyJournal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	s := newSEC90SmokeEmpty(t)
	dir := s.dir()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	scan := func(allowEmpty bool) error {
		_, err := scanJournal(ctx, dir, allowEmpty, false, smokeJournal)
		return err
	}
	if err := scan(false); !errors.Is(err, ErrRecoveryRequired) {
		t.Errorf("an empty journal: %v", err)
	}
	if err := scan(true); err != nil {
		t.Errorf("an empty journal just created: %v", err)
	}
	journal := sec90Genuine(t, dir)
	at := time.Now().UTC().Add(-time.Hour)
	for i := range operationsJournalEntries {
		id := sec90ID(9300000 + i)
		f := FenceReceipt{Version: 1, Scope: "linux_smoke_fence", OperationID: id, ProfileSHA256: profileHash(s.p), CreatedAt: at}
		if err := writeExclusiveAt(journal, id+".fence.json", f); err != nil {
			t.Fatal(err)
		}
	}
	if err := scan(false); err != nil {
		t.Errorf("%d entries: %v", operationsJournalEntries, err)
	}
	id := sec90ID(9300000 + operationsJournalEntries)
	if err := writeExclusiveAt(journal, id+".fence.json", FenceReceipt{Version: 1, Scope: "linux_smoke_fence", OperationID: id, ProfileSHA256: profileHash(s.p), CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
	if err := scan(false); !errors.Is(err, ErrRecoveryRequired) {
		t.Errorf("%d entries: %v", operationsJournalEntries+1, err)
	}
}
