//go:build linux

package hostruntime

// SEC-90 slice 5f: the fleet's route listing, route writes and owner
// workspace creation act below one pinned fleet directory per operation, and
// the snapshot restore and its readers act below one pin of the network
// workspace. The writers race in writer mode and the readers in reader mode;
// each operation is checked with the opened directory moved away inside the
// call (fleetOpenedHook, publicationJournalOpenedHook), on its descriptor
// checks against its path form, with a descriptor count with the garbage
// collector off, and its durable trace is compared with its path form's
// (sec90_slice5f_path_forms_linux_test.go).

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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
	"golang.org/x/sys/unix"
)

// The operations, in their product or path form.

func (x *sec90Fleet) restore() error {
	var st PersistentStatus
	var err error
	if x.path {
		st, err = x.f.sec90PathRestoreSnapshot(context.Background(), x.s, x.start)
	} else {
		st, err = x.f.restoreSnapshot(context.Background(), x.s, x.start)
	}
	if err == nil && st.OperationID != x.id() {
		return fmt.Errorf("restore: status %+v", st)
	}
	return err
}

func (x *sec90Fleet) references() error {
	if x.path {
		return sec90PathSnapshotRestoreReferencesAbsent(x.net, x.s.SnapshotID)
	}
	return snapshotRestoreReferencesAbsent(x.net, x.s.SnapshotID)
}

func (x *sec90Fleet) bootSource() error {
	var b, want bool
	var err error
	if x.path {
		src, e := sec90PathPersistentBootSource(x.r.mp)
		b, err = strings.Contains(src.BootArgs, "ac.boot=fork"), e
	} else {
		src, e := persistentBootSource(x.r.mp)
		b, err = strings.Contains(src.BootArgs, "ac.boot=fork"), e
	}
	want = true
	if err == nil && b != want {
		return errors.New("boot source: not the restore's fork")
	}
	return err
}

func (x *sec90Fleet) restorePrepared() error {
	var restored bool
	var err error
	if x.path {
		restored, err = restorePrepared(context.Background(), x.r.mp, x.id(), x.s.CommandSHA256)
	} else {
		var ws *os.File
		ws, err = pinPublicationRoot(x.ws)
		if os.IsNotExist(err) {
			// Start pins the workspace it locked: a missing one holds no
			// restore, as readRestore found.
			return errors.New("restore prepared: not restored")
		}
		if err != nil {
			return err
		}
		defer ws.Close()
		restored, err = restorePreparedAt(context.Background(), ws, x.r.mp, x.id(), x.s.CommandSHA256)
	}
	if err == nil && !restored {
		return errors.New("restore prepared: not restored")
	}
	return err
}

// lookup is the fleet's lookup of the routed owner: its routes read and its
// workspace created below one fleet directory, then its manager built.
func (x *sec90Fleet) lookup() error {
	var err error
	if x.path {
		_, _, err = x.f.sec90PathLookup(x.id())
	} else {
		_, _, err = x.f.lookup(x.id())
	}
	return err
}

// startNew is the fleet's start of a new owner (W1): its routes read, its
// route written and its workspace created below one fleet directory, then
// its manager built and started, which refuses the fixture's profile (its
// artifacts are not launchable): the answer is that refusal, and the route
// and the workspace are left, as before.
func (x *sec90Fleet) startNew() error {
	id, hash := sec90FleetNewOwner, strings.Repeat("e", 64)
	shape := cloneRuntimeProfile(x.f.p.RuntimeProfile)
	var err error
	if x.path {
		_, err = x.f.sec90PathStartProfile(context.Background(), id, hash, "", shape)
	} else {
		_, err = x.f.StartProfile(context.Background(), id, hash, "", shape)
	}
	return err
}

// restartNew is the fleet's restart of the restored owner as a new
// operation (W2): its routes read, its route written and its manager built
// below one fleet directory, then the manager's restart, which refuses (the
// owner has no stopped start to restart): the answer is that refusal, and
// the route is left, as before.
func (x *sec90Fleet) restartNew() error {
	s := RestartSpec{OperationID: sec90FleetNewOwner, CommandSHA256: strings.Repeat("e", 64), PreviousOperationID: x.id(), PreviousCommandSHA256: x.s.CommandSHA256, DiskOwnerOperationID: x.id(), Generation: 2}
	shape := cloneRuntimeProfile(x.f.p.RuntimeProfile)
	var err error
	if x.path {
		_, err = x.f.sec90PathRestartProfile(context.Background(), s, "", shape)
	} else {
		_, err = x.f.RestartProfile(context.Background(), s, "", shape)
	}
	return err
}

// sec90FleetNewOwner is the owner startNew creates.
var sec90FleetNewOwner = strings.Repeat("9", 32)

// sec90FleetOp is one of the slice's operations on a fresh fixture with the
// directories it pins, opens or checks.
type sec90FleetOp struct {
	name string
	// fails is set for the operations whose answer, on the fixture, is the
	// manager's refusal of the fixture's profile (startNew).
	fails bool
	build func(t *testing.T, path bool) (x *sec90Fleet, dirs map[string]string, run func() error)
}

func sec90FleetOps() []sec90FleetOp {
	op := func(name, stage string, fails bool, which []string, prepare func(t *testing.T, x *sec90Fleet), run func(x *sec90Fleet) error) sec90FleetOp {
		return sec90FleetOp{name, fails, func(t *testing.T, path bool) (*sec90Fleet, map[string]string, func() error) {
			x := newSEC90Fleet(t, stage, path)
			if prepare != nil {
				prepare(t, x)
			}
			all := map[string]string{"network": x.net, "fleet": x.fleet, "workspace": x.ws, "references": x.refsDir()}
			dirs := map[string]string{}
			for _, w := range which {
				dirs[w] = all[w]
			}
			return x, dirs, func() error { return run(x) }
		}}
	}
	refs := func(t *testing.T, x *sec90Fleet) {
		if err := os.Mkdir(x.refsDir(), 0o700); err != nil && !os.IsExist(err) {
			t.Fatal(err)
		}
	}
	return []sec90FleetOp{
		// A new restore: the route, the reference journal (created empty
		// here, so its checks are made), the reference, the owner's markers.
		op("restore", sec90FleetNone, false, []string{"network", "fleet", "references"}, refs, (*sec90Fleet).restore),
		// A restore whose prepared record is there: the markers and the
		// pair are read and checked below the owner workspace
		// (its manager not built yet, as after a helper restart).
		op("restore-replay", sec90FleetRestored, false, []string{"network", "fleet", "workspace"}, func(t *testing.T, x *sec90Fleet) { delete(x.f.managers, x.id()) }, (*sec90Fleet).restore),
		// A restore interrupted after its clone: the reference and
		// restore.json are read again and the prepared record written.
		op("restore-unprepared", sec90FleetUnprepared, false, []string{"network", "fleet", "workspace", "references"}, nil, (*sec90Fleet).restore),
		op("references", sec90FleetRestored, false, []string{"network", "fleet", "workspace", "references"}, nil, (*sec90Fleet).references),
		op("boot-source", sec90FleetRestored, false, []string{"workspace"}, nil, (*sec90Fleet).bootSource),
		op("restore-prepared", sec90FleetRestored, false, []string{"workspace"}, nil, (*sec90Fleet).restorePrepared),
		op("lookup", sec90FleetRouted, false, []string{"network", "fleet"}, nil, (*sec90Fleet).lookup),
		op("start-new", sec90FleetRestored, true, []string{"network", "fleet"}, nil, (*sec90Fleet).startNew),
		op("restart-new", sec90FleetRestored, true, []string{"network", "fleet"}, func(t *testing.T, x *sec90Fleet) { delete(x.f.managers, x.id()) }, (*sec90Fleet).restartNew),
	}
}

func sec90FleetOpNamed(t *testing.T, name string) sec90FleetOp {
	t.Helper()
	for _, o := range sec90FleetOps() {
		if o.name == name {
			return o
		}
	}
	t.Fatalf("no operation %s", name)
	return sec90FleetOp{}
}

// sec90FleetTree is the names below the network workspace and the bytes of
// the records two fixtures write alike: the routes and the profile binding
// name the fixture's profile (whose digest covers its own path) and the
// seals name inodes, so they are named only.
func sec90FleetTree(t *testing.T, x *sec90Fleet) map[string]string {
	t.Helper()
	out := map[string]string{}
	for k, v := range sec90Tree(t, x.net) {
		switch base := filepath.Base(k); {
		case strings.HasSuffix(k, "/"):
		case base == restoreMarkerName, base == restorePreparedMarkerName, strings.HasPrefix(k, snapshotRestoreDirectory+"/"):
		default:
			v = "*"
		}
		out[k] = v
	}
	return out
}

// other is a second valid owner's route (the race target in the fleet
// directory).
func (x *sec90Fleet) plantOtherRoute(t *testing.T) string {
	t.Helper()
	shape := x.r.q.FleetProfile.RuntimeProfile
	id := strings.Repeat("c", 32)
	v := fleetEntry{RuntimeProfile: shape, RuntimeProfileSHA256: shape.SHA256(), Version: 1, Owner: id, OperationID: id, CommandSHA256: strings.Repeat("b", 64), ProfileSHA256: profileHash(x.r.q.FleetProfile), NetworkMode: "isolated_no_nic", RuntimeUID: 65537, RuntimeGID: 65537}
	inventoryJSON(t, x.net, filepath.Join("fleet", id+".json"), v)
	return filepath.Join(x.fleet, id+".json")
}

// sec90RestoreRefused is the restore's typed refusal: a typed refusal, or
// the conflict the restore answers for an owner workspace it cannot open
// below the fleet directory (as for one whose restore record is missing).
func sec90RestoreRefused(err error) bool {
	return sec65Recovery(err) || errors.Is(err, ErrProfileConflict)
}

// plantOtherReference publishes a reference of another restore (another
// operation of the same snapshot whose owner holds its prepared record), the
// race target in the reference journal.
func (x *sec90Fleet) plantOtherReference(t *testing.T) string {
	t.Helper()
	r := x.r.record
	id := strings.Repeat("c", 32)
	r.Spec.OperationID, r.Spec.Identity.OperationID = id, id
	r.Spec.SnapshotID = strings.Repeat("6", 32)
	r.Spec.Identity.SnapshotID = r.Spec.SnapshotID
	r.Manifest.Command.SnapshotID = r.Spec.SnapshotID
	r.Spec.ManifestSHA256 = r.Manifest.SHA256()
	if !r.valid() {
		t.Fatal("reference fixture")
	}
	if err := snapshotWrite(x.refsDir(), id+".json", r); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(x.refsDir(), id+".json")
}

// forget removes the owner workspace a lookup created, through the genuine
// fleet directory, and the manager the fleet built, so the next lookup
// creates both again.
func (x *sec90Fleet) forget() {
	_ = unix.Unlinkat(int(x.genuineFleet.Fd()), x.id(), unix.AT_REMOVEDIR)
	delete(x.f.managers, x.id())
}

func sec90Slice5fWriters() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		// The restore of an owner interrupted after its clone: its reference
		// and its prepared record are collected after each call, so every
		// call publishes them again below the reference journal and the
		// owner workspace, after reading the routes, restore.json and the
		// pair below the same pins. (A new restore cannot be repeated: its
		// route and workspace stay.)
		{Name: "snapshot-restore", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			x := newSEC90Fleet(t, sec90FleetUnprepared, false)
			target := x.plantOtherReference(t)
			ws, refs := sec90Genuine(t, x.ws), sec90Genuine(t, x.refsDir())
			return hostpathtest.Record{Root: x.refsDir(), Base: filepath.Dir(x.net), Target: target, Refused: sec90RestoreRefused, Writes: true, Read: func() error {
				err := x.restore()
				sec90Collect(refs, x.id()+".json")
				sec90Collect(ws, restorePreparedMarkerName)
				return err
			}}
		}},
		// The same restore, racing the owner workspace it writes its
		// prepared record into (the fleet directory and the network
		// workspace race in the owner-workspace writer and the readers).
		{Name: "snapshot-restore-workspace", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			x := newSEC90Fleet(t, sec90FleetUnprepared, false)
			ws, refs := sec90Genuine(t, x.ws), sec90Genuine(t, x.refsDir())
			return hostpathtest.Record{Root: x.ws, Base: filepath.Dir(x.net), Target: x.marker(restoreMarkerName), Refused: sec90RestoreRefused, Writes: true, Read: func() error {
				err := x.restore()
				sec90Collect(refs, x.id()+".json")
				sec90Collect(ws, restorePreparedMarkerName)
				return err
			}}
		}},
		// The fleet's owner workspace: the lookup of a routed owner creates
		// it below the fleet directory; it and the manager built are removed
		// after each call.
		{Name: "owner-workspace", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			x := newSEC90Fleet(t, sec90FleetRouted, false)
			target := x.plantOtherRoute(t)
			return hostpathtest.Record{Root: x.net, Target: target, Refused: sec90RestoreRefused, Writes: true, Read: func() error {
				defer x.forget()
				err := x.lookup()
				// For this restore route without a workspace, managerWithNetworkAt
				// checks for a restore reference before mkdir. A root exchange
				// can prevent that check and must leave the owner uncreated.
				if errors.Is(err, ErrProfileConflict) {
					_, statErr := lstatJournalAt(x.genuineFleet, x.id())
					if !os.IsNotExist(statErr) || x.f.managers[x.id()] != nil {
						return errors.New("restore conflict left an owner workspace or manager")
					}
				}
				return err
			}}
		}},
	}
}

func sec90Slice5fReaders() []hostpathtest.Reader {
	owner := func(stage string, target func(x *sec90Fleet) string, read func(x *sec90Fleet) error) func(t *testing.T) hostpathtest.Record {
		return func(t *testing.T) hostpathtest.Record {
			x := newSEC90Fleet(t, stage, false)
			return hostpathtest.Record{Root: x.ws, Base: filepath.Dir(x.net), Target: target(x), Refused: sec65Recovery, Read: func() error { return read(x) }}
		}
	}
	return []hostpathtest.Reader{
		// The replay of a prepared restore, racing the owner workspace it
		// reads its records and pair below.
		{Name: "restore-replay", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			x := newSEC90Fleet(t, sec90FleetRestored, false)
			return hostpathtest.Record{Root: x.ws, Base: filepath.Dir(x.net), Target: x.marker(restorePreparedMarkerName), Refused: sec90RestoreRefused, Read: x.restore}
		}},
		// The fleet's route read, racing the fleet directory and the network
		// workspace.
		{Name: "fleet-routes", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			x := newSEC90Fleet(t, sec90FleetRestored, false)
			return hostpathtest.Record{Root: x.net, Target: x.routePath(), Refused: sec65Recovery, Read: func() error {
				routes, err := x.f.entries()
				if err == nil && len(routes) != 1 {
					return fmt.Errorf("routes: %d", len(routes))
				}
				return err
			}}
		}},
		{Name: "restore-references", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			x := newSEC90Fleet(t, sec90FleetRestored, false)
			return hostpathtest.Record{Root: x.net, Target: filepath.Join(x.refsDir(), x.id()+".json"), Refused: sec65Recovery, Read: x.references}
		}},
		{Name: "restore-boot-source", NeedsRoot: true, Build: owner(sec90FleetRestored, func(x *sec90Fleet) string { return x.marker(restoreMarkerName) }, (*sec90Fleet).bootSource)},
		{Name: "restore-prepared", NeedsRoot: true, Build: owner(sec90FleetRestored, func(x *sec90Fleet) string { return x.marker(restorePreparedMarkerName) }, (*sec90Fleet).restorePrepared)},
	}
}

// No slice 5f writer or reader is a known loser: each pins its directories
// once and acts below them.
func TestSEC90AncestorAndRootRacesAgainstFleetWriters(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice5fWriters(), nil)
}

func TestSEC90AncestorAndRootRacesAgainstFleetReaders(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice5fReaders(), nil)
}

// sec90OnFleetOpen installs fleetOpenedHook and publicationJournalOpenedHook:
// the first time a product call pins or opens the directory named opened,
// the directory move is renamed to move+"-opened" and, when build is set,
// build makes a new tree at move from the moved one. It returns the moved
// path.
func sec90OnFleetOpen(t *testing.T, opened, move string, build func(moved string)) string {
	t.Helper()
	moved := move + "-opened"
	var once sync.Once
	hook := func(d *os.File) {
		if filepath.Clean(d.Name()) != opened {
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
	fleetOpenedHook, publicationJournalOpenedHook = hook, hook
	t.Cleanup(func() { fleetOpenedHook, publicationJournalOpenedHook = nil, nil })
	return moved
}

// SEC-90 slice 5f: every operation acts below the directory it opened. The
// opened directory (or the pinned network workspace) is moved away inside
// the call; a copy takes its path ("replaced": its records are not records
// where a read by path would notice, or the record that decides the answer
// is missing from it) or nothing does ("missing"). The operation must give
// its answer from the moved tree, leave the tree at the path as it was, and
// make no barrier on it.
func TestSEC90Slice5fActsBelowOpenedDirectory(t *testing.T) {
	both := []string{"replaced", "missing"}
	replaced := []string{"replaced"}
	type moveCase struct {
		name, op string
		phases   []string
		// opened is the directory whose open moves, move the path moved
		// (opened or one of its ancestors); garbage the records a
		// replacement garbles and drop the ones it drops (relative to move);
		// check checks the moved tree.
		opened, move func(x *sec90Fleet) string
		garbage      func(t *testing.T, x *sec90Fleet) []string
		drop         func(x *sec90Fleet) []string
		check        func(t *testing.T, x *sec90Fleet, moved string)
		// epilogue is set for the operations that end with the fleet's
		// accounting (admission, releaseIdle): it reads the fleet directory
		// and the network workspace's journals again through pins of its own
		// by path, so it may fsync the copy at the path after the call's own
		// work. Those cases check the trees, not the barriers.
		epilogue bool
		// labels are the slice's own barriers that, in an epilogue case,
		// must still not be made at the path (the accounting's own pins make
		// others).
		labels []string
		// fix adjusts the trees right after the move.
		fix func(t *testing.T, x *sec90Fleet, moved string)
		// fails is set when the operation's answer is the manager's refusal
		// of the fixture's profile (startNew).
		fails bool
	}
	ws := func(x *sec90Fleet) string { return x.ws }
	net := func(x *sec90Fleet) string { return x.net }
	fleet := func(x *sec90Fleet) string { return x.fleet }
	refs := (*sec90Fleet).refsDir
	records := func(dir func(x *sec90Fleet) string) func(t *testing.T, x *sec90Fleet) []string {
		return func(t *testing.T, x *sec90Fleet) []string { return sec90ImportRecords(t, dir(x)) }
	}
	rel := func(dir, move func(x *sec90Fleet) string) func(t *testing.T, x *sec90Fleet) []string {
		return func(t *testing.T, x *sec90Fleet) []string {
			var out []string
			for _, n := range sec90ImportRecords(t, dir(x)) {
				if strings.Contains(n, "persistent-disks/") || strings.HasPrefix(n, "paired-snapshots/") {
					continue
				}
				r, _ := filepath.Rel(move(x), filepath.Join(dir(x), n))
				out = append(out, r)
			}
			return out
		}
	}
	restored := func(t *testing.T, x *sec90Fleet, ws string) {
		sec90ImportHolds(t, ws, restoreMarkerName, restorePreparedMarkerName)
	}
	inNet := func(t *testing.T, x *sec90Fleet, moved string) {
		r, _ := filepath.Rel(x.net, x.ws)
		restored(t, x, filepath.Join(moved, r))
		sec90ImportHolds(t, moved, filepath.Join("fleet", x.id()+".json"), filepath.Join(snapshotRestoreDirectory, x.id()+".json"))
	}
	// genuinePairs puts the genuine paired snapshots back at the path: the
	// restore reads them by path, as before (their family is not this
	// slice's), and a copy's seals name other inodes.
	genuinePairs := func(t *testing.T, x *sec90Fleet, moved string) {
		copied := filepath.Join(x.net, "paired-snapshots")
		if err := os.RemoveAll(copied); err != nil {
			t.Error(err)
		}
		if err := os.Rename(filepath.Join(moved, "paired-snapshots"), copied); err != nil {
			t.Error(err)
		}
	}
	cases := []moveCase{
		// The network workspace moves at the restore's pin: the routes, the
		// route, the reference and the markers are read and written below
		// it. The copy's routes are not records.
		{name: "restore-network", op: "restore", phases: replaced, opened: net, move: net, epilogue: true, labels: []string{"dir:runtime"}, fix: genuinePairs, check: inNet},
		// The fleet directory moves at its open below the pin: the route and
		// the owner workspace's markers land in it.
		{name: "restore-fleet", op: "restore", phases: replaced, opened: fleet, move: fleet, epilogue: true, labels: []string{"dir:fleet"}, check: func(t *testing.T, x *sec90Fleet, moved string) {
			sec90ImportHolds(t, moved, x.id()+".json", filepath.Join(x.id(), restoreMarkerName), filepath.Join(x.id(), restorePreparedMarkerName))
		}},
		{name: "restore-workspace", op: "restore", phases: replaced, opened: ws, move: ws, epilogue: true, check: func(t *testing.T, x *sec90Fleet, moved string) { restored(t, x, moved) }},
		{name: "restore-references", op: "restore", phases: both, opened: refs, move: refs, epilogue: true, check: func(t *testing.T, x *sec90Fleet, moved string) {
			sec90ImportHolds(t, moved, x.id()+".json")
		}},
		// The replay reads the owner's records and checks its pair below the
		// workspace it opened: the copy's records are not records.
		{name: "restore-replay-workspace", op: "restore-replay", phases: replaced, opened: ws, move: ws, garbage: records(ws), epilogue: true},
		{name: "restore-replay-fleet", op: "restore-replay", phases: replaced, opened: fleet, move: fleet, garbage: rel(fleet, fleet), epilogue: true, labels: []string{"dir:fleet"}},
		{name: "restore-unprepared-workspace", op: "restore-unprepared", phases: replaced, opened: ws, move: ws, garbage: records(ws), epilogue: true, check: func(t *testing.T, x *sec90Fleet, moved string) { restored(t, x, moved) }},
		{name: "restore-unprepared-references", op: "restore-unprepared", phases: replaced, opened: refs, move: refs, garbage: records(refs), epilogue: true},
		// The reference proof reads the references and the owner's prepared
		// record below one pin: a copy whose prepared record is missing would
		// hold the snapshot busy.
		{name: "references-network", op: "references", phases: replaced, opened: net, move: net, drop: func(x *sec90Fleet) []string {
			r, _ := filepath.Rel(x.net, x.marker(restorePreparedMarkerName))
			return []string{r}
		}},
		{name: "references-references", op: "references", phases: replaced, opened: refs, move: refs, garbage: records(refs)},
		{name: "boot-source-workspace", op: "boot-source", phases: replaced, opened: ws, move: ws, garbage: records(ws)},
		{name: "restore-prepared-workspace", op: "restore-prepared", phases: replaced, opened: ws, move: ws, garbage: records(ws)},
		// The fleet creates the owner workspace below the fleet directory it
		// read the routes from.
		{name: "lookup-fleet", op: "lookup", phases: both, opened: fleet, move: fleet, check: func(t *testing.T, x *sec90Fleet, moved string) {
			if st, err := os.Lstat(filepath.Join(moved, x.id())); err != nil || !st.IsDir() {
				t.Errorf("the owner workspace was not created in the moved fleet directory: %v", err)
			}
		}},
		{name: "lookup-network", op: "lookup", phases: replaced, opened: net, move: net, check: func(t *testing.T, x *sec90Fleet, moved string) {
			if st, err := os.Lstat(filepath.Join(moved, "fleet", x.id())); err != nil || !st.IsDir() {
				t.Errorf("the owner workspace was not created in the moved network workspace: %v", err)
			}
		}},
		// A restart's route lands in the fleet directory its routes were
		// read from.
		{name: "restart-new-fleet", op: "restart-new", phases: replaced, opened: fleet, move: fleet, garbage: rel(fleet, fleet), fails: true, epilogue: true, labels: []string{"dir:fleet"}, check: func(t *testing.T, x *sec90Fleet, moved string) {
			sec90ImportHolds(t, moved, sec90FleetNewOwner+".json")
		}},
		// A new owner's route and workspace land in the fleet directory its
		// routes were read from.
		{name: "start-new-fleet", op: "start-new", phases: replaced, opened: fleet, move: fleet, garbage: rel(fleet, fleet), fails: true, epilogue: true, labels: []string{"dir:fleet"}, check: func(t *testing.T, x *sec90Fleet, moved string) {
			sec90ImportHolds(t, moved, sec90FleetNewOwner+".json")
			if st, err := os.Lstat(filepath.Join(moved, sec90FleetNewOwner)); err != nil || !st.IsDir() {
				t.Errorf("the owner workspace was not created in the moved fleet directory: %v", err)
			}
		}},
	}
	for _, c := range cases {
		for _, phase := range c.phases {
			t.Run(c.name+"/"+phase, func(t *testing.T) {
				op := sec90FleetOpNamed(t, c.op)
				x, _, run := op.build(t, false)
				var garbage, drop []string
				if c.garbage != nil {
					garbage = c.garbage(t, x)
				}
				if c.drop != nil {
					drop = c.drop(x)
				}
				opened, move := c.opened(x), c.move(x)
				var copied map[string]string
				var hooked atomic.Bool
				moved := sec90OnFleetOpen(t, opened, move, func(moved string) {
					if phase == "replaced" {
						sec90CopyTree(t, moved, move, garbage...)
						for _, n := range drop {
							if err := os.Remove(filepath.Join(move, n)); err != nil {
								t.Error(err)
							}
						}
						if c.fix != nil {
							c.fix(t, x, moved)
						}
						copied = sec90Tree(t, move)
					}
					hooked.Store(true)
				})
				var err error
				if c.epilogue {
					err = sec90NoBarrierLabeled(t, move, &hooked, c.labels, run)
				} else {
					err = sec90NoBarrierAfter(t, move, &hooked, run)
				}
				if (err != nil) != c.fails {
					t.Fatalf("operation: %v", err)
				}
				fleetOpenedHook, publicationJournalOpenedHook = nil, nil
				if !hooked.Load() {
					t.Fatal("the operation did not open the directory")
				}
				if got := sec90Tree(t, move); !maps.Equal(got, copied) {
					t.Errorf("the tree at the path changed:\n  was %v\n  now %v", copied, got)
				}
				if c.check != nil {
					c.check(t, x, moved)
				}
			})
		}
	}
}

// sec90NoBarrierLabeled is sec90NoBarrierAfter counting only the barriers
// whose label is one of labels (none when labels is empty).
func sec90NoBarrierLabeled(t *testing.T, path string, moved *atomic.Bool, labels []string, run func() error) error {
	t.Helper()
	var mu sync.Mutex
	var bad []string
	durableHook = func(op durableOp) error {
		if !op.Done || op.FD < 0 || !moved.Load() || !slices.Contains(labels, op.Label) {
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

// SEC-90 slice 5f: the publication import (slice 5e) reads the routes, and
// writes its route alias and creates the owner workspace, below the fleet
// directory it opened beneath its pin of the network workspace, not through
// pins of the fleet directory of their own by path. The fleet directory is
// moved away right after the import opened it and a copy whose routes are
// not records takes its path: the import answers from the moved directory.
func TestSEC90Slice5fImportReadsRoutesBelowItsPin(t *testing.T) {
	for _, op := range []string{"begin-replay", "chunk", "seal", "abort"} {
		t.Run(op, func(t *testing.T) {
			x, _, run := sec90ImportOpNamed(t, op).build(t, false)
			var copied map[string]string
			var hooked atomic.Bool
			moved := sec90OnFleetOpen(t, x.fleet, x.fleet, func(moved string) {
				var garbage []string
				for _, n := range sec90ImportRecords(t, moved) {
					if !strings.Contains(n, "/") {
						garbage = append(garbage, n)
					}
				}
				sec90CopyTree(t, moved, x.fleet, garbage...)
				copied = sec90Tree(t, x.fleet)
				hooked.Store(true)
			})
			// The import's own records sit below the owner workspace, which
			// the copy holds too; the accounting (releaseIdle, the abort's
			// admission) reads by pins of its own: the trees are checked.
			if err := run(); err != nil {
				t.Fatalf("operation: %v", err)
			}
			fleetOpenedHook, publicationJournalOpenedHook = nil, nil
			if !hooked.Load() {
				t.Fatal("the operation did not open the fleet directory")
			}
			if got := sec90Tree(t, x.fleet); !maps.Equal(got, copied) {
				t.Errorf("the tree at the path changed:\n  was %v\n  now %v", copied, got)
			}
			_ = moved
		})
	}
	// The import's owner manager, built below the fleet directory the
	// routes were read from: its workspace's mkdir and the directory's
	// barrier are made there, never at the path.
	t.Run("chunk-manager-built", func(t *testing.T) {
		x, _, run := sec90ImportOpNamed(t, "chunk").build(t, false)
		delete(x.f.managers, x.id())
		x.f.ctx = context.Background()
		fleetManagerHook = sec90FleetManager
		t.Cleanup(func() { fleetManagerHook = nil })
		var hooked atomic.Bool
		sec90OnFleetOpen(t, x.fleet, x.fleet, func(moved string) {
			sec90CopyTree(t, moved, x.fleet)
			hooked.Store(true)
		})
		if err := sec90NoBarrierAfter(t, x.fleet, &hooked, run); err != nil {
			t.Fatal(err)
		}
		if !hooked.Load() || x.f.managers[x.id()] == nil {
			t.Fatal("the chunk did not open the fleet directory and build the manager")
		}
	})
	// A new import's route alias lands in the fleet directory the routes
	// were read from.
	t.Run("route-alias", func(t *testing.T) {
		x, _, run := sec90ImportOpNamed(t, "route-alias").build(t, false)
		moved := sec90OnFleetOpen(t, x.fleet, x.fleet, nil)
		if err := run(); err != nil {
			t.Fatal(err)
		}
		sec90ImportHolds(t, moved, x.id()+".json")
		if _, err := os.Lstat(x.fleet); !os.IsNotExist(err) {
			t.Errorf("a fleet directory was created at the path: %v", err)
		}
	})
}

// sec90FleetModes are sec90ImportModes: group- and other-readable,
// -searchable and -writable, a foreign owner, and the setgid, sticky and
// setuid bits.
var sec90FleetModes = sec90ImportModes

// SEC-90 slice 5f: every operation checks each directory on its descriptor
// as its path form checked it by path, and acts alike. For each directory
// and each mode or owner, the product and its path form run on identical
// fixtures and must give the same answer and leave the same tree: the fleet
// directory and its parent as entries checked them (the current user's, not
// group- or other-writable), the reference journal as trusted checks it
// (root-owned, not group- or other-writable, and the same of every
// ancestor), and the owner workspace with no check where the path forms
// made none.
func TestSEC90Slice5fChecksMatchPathForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	refusals := 0
	for _, op := range sec90FleetOps() {
		_, dirs, _ := op.build(t, false)
		for _, which := range slices.Sorted(maps.Keys(dirs)) {
			for _, c := range sec90FleetModes {
				t.Run(fmt.Sprintf("%s/%s/%v-%d", op.name, which, c.mode, c.owner), func(t *testing.T) {
					var answers [2]error
					var trees [2]map[string]string
					for i, path := range []bool{false, true} {
						x, dirs, run := op.build(t, path)
						target := dirs[which]
						if err := os.Chown(target, c.owner, c.owner); err != nil {
							t.Fatal(err)
						}
						if err := os.Chmod(target, c.mode); err != nil {
							t.Fatal(err)
						}
						answers[i] = run()
						trees[i] = sec90FleetTree(t, x)
						if err := os.Chown(target, 0, 0); err != nil {
							t.Fatal(err)
						}
						if err := os.Chmod(target, 0o700); err != nil {
							t.Fatal(err)
						}
					}
					if sec90Kind(answers[0]) != sec90Kind(answers[1]) {
						t.Errorf("%v (%s), the path form %v (%s)", answers[0], sec90Kind(answers[0]), answers[1], sec90Kind(answers[1]))
					}
					if d := sec90ImportTreeDiff(trees[0], trees[1]); len(d) != 0 {
						t.Errorf("the trees differ (product, path): %v", d)
					}
					if answers[0] != nil && sec90Typed(answers[0]) {
						refusals++
					}
				})
			}
		}
	}
	if refusals == 0 {
		t.Fatal("no check refused")
	}
}

// SEC-90 slice 5f: the checks are made on the descriptors, not repeated on
// the path. Right after a directory with a check is opened it is moved away
// and made group-writable, and a copy that passes every check takes its
// path: the operation refuses, and neither tree changes.
func TestSEC90Slice5fChecksPinnedDirectories(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, c := range []struct{ op, which string }{
		{"restore", "fleet"}, {"restore", "references"}, {"restore-replay", "fleet"}, {"lookup", "fleet"}, {"start-new", "fleet"}, {"restart-new", "fleet"},
	} {
		t.Run(c.op+"/"+c.which, func(t *testing.T) {
			x, dirs, run := sec90FleetOpNamed(t, c.op).build(t, false)
			target := dirs[c.which]
			var copied map[string]string
			moved := sec90OnFleetOpen(t, target, target, func(moved string) {
				sec90CopyTree(t, moved, target)
				copied = sec90Tree(t, target)
				if err := os.Chmod(moved, 0o720); err != nil {
					t.Error(err)
				}
			})
			t.Cleanup(func() { os.Chmod(moved, 0o700) })
			was := sec90Tree(t, target)
			err := run()
			fleetOpenedHook, publicationJournalOpenedHook = nil, nil
			if copied == nil {
				t.Fatal("the operation did not open the directory")
			}
			if err == nil || !sec90Typed(err) {
				t.Fatalf("an operation below a refused pinned %s: %v", c.which, err)
			}
			if got := sec90Tree(t, target); !maps.Equal(got, copied) {
				t.Errorf("the copy at the path changed:\n  was %v\n  now %v", copied, got)
			}
			if got := sec90Tree(t, moved); !maps.Equal(got, was) {
				t.Errorf("the pinned %s changed:\n  was %v\n  now %v", c.which, was, got)
			}
			_ = x
		})
	}
	// The fleet directory's parent (the network workspace) is checked on
	// its descriptor as well.
	t.Run("lookup/network", func(t *testing.T) {
		x, _, run := sec90FleetOpNamed(t, "lookup").build(t, false)
		var hooked atomic.Bool
		fleetOpenedHook = func(d *os.File) {
			if filepath.Clean(d.Name()) == x.net && !hooked.Load() {
				hooked.Store(true)
				if err := os.Chmod(x.net, 0o720); err != nil {
					t.Error(err)
				}
			}
		}
		t.Cleanup(func() { fleetOpenedHook = nil; os.Chmod(x.net, 0o700) })
		err := run()
		if !hooked.Load() {
			t.Fatal("the lookup did not pin the network workspace")
		}
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("a lookup below a group-writable network workspace: %v", err)
		}
		if _, err := os.Lstat(x.ws); !os.IsNotExist(err) {
			t.Errorf("the owner workspace was created: %v", err)
		}
	})
}

// SEC-90 slice 5f: a directory that appears between the operation's read
// (missing) and its mkdirat (EEXIST), or an existing one whose mode or
// owner changes there, passes the same checks as one that was there all
// along: the reference journal trusted's, as the path form checked it after
// its mkdir, and the owner workspace none (its manager checks it). The
// directory is planted inside the operation's mkdir with each mode or owner;
// the product and its path form give the same answer and leave the same
// tree.
func TestSEC90Slice5fChecksDirectoryCreatedConcurrently(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	rows := []struct {
		name, label string
		build       func(t *testing.T, path bool) (*sec90Fleet, string, func() error)
		existing    bool
		checked     bool
	}{
		{"references", "snapshot-restores-dir", func(t *testing.T, path bool) (*sec90Fleet, string, func() error) {
			x := newSEC90Fleet(t, sec90FleetNone, path)
			return x, x.refsDir(), x.restore
		}, false, true},
		{"references-existing", "snapshot-restores-dir", func(t *testing.T, path bool) (*sec90Fleet, string, func() error) {
			x := newSEC90Fleet(t, sec90FleetNone, path)
			if err := os.Mkdir(x.refsDir(), 0o700); err != nil {
				t.Fatal(err)
			}
			return x, x.refsDir(), x.restore
		}, true, true},
		{"owner-workspace", "owner-workspace", func(t *testing.T, path bool) (*sec90Fleet, string, func() error) {
			x := newSEC90Fleet(t, sec90FleetRouted, path)
			return x, x.ws, x.lookup
		}, false, false},
	}
	for _, row := range rows {
		for _, c := range sec90FleetModes {
			t.Run(fmt.Sprintf("%s/%v-%d", row.name, c.mode, c.owner), func(t *testing.T) {
				var answers [2]error
				var trees [2]map[string]string
				for i, path := range []bool{false, true} {
					x, dir, run := row.build(t, path)
					planted := false
					durableHook = func(op durableOp) error {
						if op.Kind == "mkdir" && op.Label == row.label && !op.Done && !planted {
							planted = true
							if !row.existing {
								if err := os.Mkdir(dir, 0o700); err != nil {
									t.Error(err)
								}
							}
							if err := os.Chown(dir, c.owner, c.owner); err != nil {
								t.Error(err)
							}
							if err := os.Chmod(dir, c.mode); err != nil {
								t.Error(err)
							}
						}
						return nil
					}
					answers[i] = run()
					durableHook = nil
					if !planted {
						t.Fatalf("path %v: the operation never created the directory", path)
					}
					trees[i] = sec90FleetTree(t, x)
				}
				if sec90Kind(answers[0]) != sec90Kind(answers[1]) {
					t.Errorf("%v (%s), the path form %v (%s)", answers[0], sec90Kind(answers[0]), answers[1], sec90Kind(answers[1]))
				}
				if d := sec90ImportTreeDiff(trees[0], trees[1]); len(d) != 0 {
					t.Errorf("the trees differ (product, path): %v", d)
				}
				if row.checked {
					writable := c.mode&0o022 != 0 || c.owner != 0
					if writable != (answers[0] != nil) || answers[0] != nil && !errors.Is(answers[0], errUntrustedNamespace) {
						t.Errorf("a planted %v/%d reference journal: %v", c.mode, c.owner, answers[0])
					}
				}
			})
		}
	}
}

// SEC-90 slice 5f: the operations keep their answers at the edges, each
// against its path form: a directory missing gives the same answer. A
// directory that is a symlink or a file may change the answer, but only to a
// typed refusal: the path forms followed a symlinked fleet directory, owner
// workspace or reference journal (or failed with the kernel's or trusted's
// untyped error), and never accepted where the product refuses.
func TestSEC90Slice5fReaderEdges(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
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
	for _, op := range sec90FleetOps() {
		_, dirs, _ := op.build(t, false)
		for _, which := range slices.Sorted(maps.Keys(dirs)) {
			for _, kind := range []string{"missing", "symlink", "file"} {
				t.Run(op.name+"/"+which+"/"+kind, func(t *testing.T) {
					var answers [2]error
					for i, path := range []bool{false, true} {
						_, dirs, run := op.build(t, path)
						swap[kind](t, dirs[which])
						answers[i] = run()
					}
					same := sec90Kind(answers[0]) == sec90Kind(answers[1])
					if kind == "missing" && !same {
						t.Errorf("%v (%s), the path form %v (%s)", answers[0], sec90Kind(answers[0]), answers[1], sec90Kind(answers[1]))
					}
					if !same && (answers[0] == nil || !sec90Typed(answers[0]) && !errors.Is(answers[0], ErrProfileConflict) && !errors.Is(answers[0], ErrBusy)) {
						t.Errorf("%v (%s), the path form %v (%s): a changed answer must be a typed refusal", answers[0], sec90Kind(answers[0]), answers[1], sec90Kind(answers[1]))
					}
				})
			}
		}
	}
}

// sec90FleetRoutes fills the fleet directory with n entries: owner routes
// (each a valid record of its own owner) and their workspaces, two entries
// per owner, plus one route without a workspace when n is odd.
func sec90FleetRoutes(t *testing.T, x *sec90Fleet, n int) {
	t.Helper()
	shape := x.r.q.FleetProfile.RuntimeProfile
	for i := 0; i < (n+1)/2; i++ {
		id := fmt.Sprintf("%032x", 0xf000+i)
		v := fleetEntry{RuntimeProfile: shape, RuntimeProfileSHA256: shape.SHA256(), Version: 1, Owner: id, OperationID: id, CommandSHA256: strings.Repeat("b", 64), ProfileSHA256: profileHash(x.r.q.FleetProfile), NetworkMode: "isolated_no_nic", RuntimeUID: uint32(65536 + i%1024), RuntimeGID: uint32(65536 + i%1024)}
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(x.fleet, id+".json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if 2*i+1 < n {
			if err = os.Mkdir(filepath.Join(x.fleet, id), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// sec90RecordReads counts the durable reads of records (the read: fsyncs)
// a call makes.
func sec90RecordReads(t *testing.T, call func() error) (int, error) {
	t.Helper()
	var reads atomic.Int64
	durableHook = func(op durableOp) error {
		if op.Kind == "fsync" && strings.HasPrefix(op.Label, "read:") && !op.Done {
			reads.Add(1)
		}
		return nil
	}
	defer func() { durableHook = nil }()
	err := call()
	return int(reads.Load()), err
}

// SEC-90 slice 5f: the route listing is bounded as before: 2,048 entries
// are read, and a fleet directory with 2,049 is refused before any record is
// read, whatever the directory order.
func TestSEC90Slice5fRouteListingBound(t *testing.T) {
	for _, c := range []struct {
		n       int
		refused bool
	}{{2048, false}, {2049, true}} {
		t.Run(fmt.Sprint(c.n), func(t *testing.T) {
			x := newSEC90Fleet(t, sec90FleetNone, false)
			sec90FleetRoutes(t, x, c.n)
			var got map[string]fleetEntry
			reads, err := sec90RecordReads(t, func() error {
				var e error
				got, e = x.f.entries()
				return e
			})
			if c.refused {
				if !errors.Is(err, ErrRecoveryRequired) || reads != 0 {
					t.Fatalf("a %d-entry fleet directory: %v after %d record reads", c.n, err, reads)
				}
				return
			}
			if err != nil || len(got) != (c.n+1)/2 || reads != len(got) {
				t.Fatalf("a %d-entry fleet directory: %d routes, %d record reads, %v", c.n, len(got), reads, err)
			}
		})
	}
}

// sec90FleetReferences fills the reference journal with n references to
// other snapshots (each a valid record of its own operation).
func sec90FleetReferences(t *testing.T, x *sec90Fleet, n int) {
	t.Helper()
	if err := os.MkdirAll(x.refsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		id := fmt.Sprintf("%032x", 0xe000+i)
		r := x.r.record
		r.Spec.OperationID, r.Spec.Identity.OperationID = id, id
		r.Spec.SnapshotID = strings.Repeat("6", 32)
		r.Spec.Identity.SnapshotID = r.Spec.SnapshotID
		r.Manifest.Command.SnapshotID = r.Spec.SnapshotID
		r.Spec.ManifestSHA256 = r.Manifest.SHA256()
		if !r.valid() {
			t.Fatal("reference fixture")
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(x.refsDir(), id+".json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// SEC-90 slice 5f: the reference journal is bounded as before: 2,048
// references are read, and a journal with 2,049 is refused before any
// record is read, whatever the directory order.
func TestSEC90Slice5fReferenceListingBound(t *testing.T) {
	for _, c := range []struct {
		n       int
		refused bool
	}{{2048, false}, {2049, true}} {
		for _, path := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/path-%v", c.n, path), func(t *testing.T) {
				x := newSEC90Fleet(t, sec90FleetNone, path)
				sec90FleetReferences(t, x, c.n)
				reads, err := sec90RecordReads(t, x.references)
				if c.refused {
					if !errors.Is(err, ErrRecoveryRequired) || reads != 0 {
						t.Fatalf("a %d-entry reference journal: %v after %d record reads", c.n, err, reads)
					}
					return
				}
				if err != nil || reads != c.n {
					t.Fatalf("a %d-entry reference journal: %d record reads, %v", c.n, reads, err)
				}
			})
		}
	}
}

// SEC-90 slice 5f: the restore releases the owner lock it takes before the
// launch, which takes it again (the lock is a fresh open file description
// of the pinned workspace, not one shared with the pin it keeps open); a
// workspace another holder locked is busy.
func TestSEC90Slice5fRestoreOwnerLock(t *testing.T) {
	x := newSEC90Fleet(t, sec90FleetNone, false)
	launched := false
	_, err := x.f.restoreSnapshot(context.Background(), x.s, func(m *PersistentManager) (PersistentStatus, error) {
		lock, err := persistentProfileLock(m.p)
		if err != nil {
			return PersistentStatus{}, fmt.Errorf("the launch cannot take the owner lock: %w", err)
		}
		lock.Close()
		launched = true
		return x.start(m)
	})
	if err != nil || !launched {
		t.Fatalf("restore: %v (launched %v)", err, launched)
	}
	x = newSEC90Fleet(t, sec90FleetUnprepared, false)
	held, err := persistentProfileLock(x.r.mp)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err = x.restore(); !errors.Is(err, ErrBusy) {
		t.Fatalf("a restore of a locked owner: %v", err)
	}
	if _, err := os.Lstat(x.marker(restorePreparedMarkerName)); !os.IsNotExist(err) {
		t.Errorf("a restore of a locked owner wrote its record: %v", err)
	}
}

// SEC-90 slice 5f: a manager already built is the route's only if it runs
// the route's runtime profile, as before: the fleet refuses one built for
// another profile rather than reuse it.
func TestSEC90Slice5fBuiltManagerRunsTheRouteProfile(t *testing.T) {
	for _, path := range []bool{false, true} {
		x := newSEC90Fleet(t, sec90FleetRestored, path)
		m := x.f.managers[x.id()]
		if m == nil {
			t.Fatal("no manager built")
		}
		m.p.RuntimeProfileSHA256 = strings.Repeat("0", 64)
		var err error
		if path {
			_, _, err = x.f.sec90PathLookup(x.id())
		} else {
			_, _, err = x.f.lookup(x.id())
		}
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("path %v: a manager built for another profile: %v", path, err)
		}
	}
}

// SEC-90 slice 5f: the owner lock below the pinned workspace keeps the path
// form's recovery fence: a profile the fence refuses is refused, and the
// lock taken is released.
func TestSEC90Slice5fOwnerLockKeepsRecoveryFence(t *testing.T) {
	x := newSEC90Fleet(t, sec90FleetUnprepared, false)
	ws, err := pinPublicationRoot(x.ws)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	p := x.r.mp
	p.recoveryStateDirectory = filepath.Join(x.net, "absent-registry")
	for _, lock := range []func() (*os.File, error){
		func() (*os.File, error) { return persistentProfileLockAt(ws, p) },
		func() (*os.File, error) { return persistentProfileLock(p) },
	} {
		if f, err := lock(); err == nil || !errors.Is(err, ErrInvalid) {
			if f != nil {
				f.Close()
			}
			t.Fatalf("a fenced profile: %v, want ErrInvalid as the path form", err)
		}
		held, err := persistentProfileLock(x.r.mp)
		if err != nil {
			t.Fatalf("the refused lock was kept: %v", err)
		}
		held.Close()
	}
}

// SEC-90 slice 5f: a busy owner lock closes the descriptor it opened for
// the lock.
func TestSEC90Slice5fBusyOwnerLockClosesItsDescriptor(t *testing.T) {
	x := newSEC90Fleet(t, sec90FleetUnprepared, false)
	ws, err := pinPublicationRoot(x.ws)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	held, err := persistentProfileLock(x.r.mp)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	gc := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(gc)
	before := sec90ImportOpen(t)
	for range 20 {
		if f, err := persistentProfileLockAt(ws, x.r.mp); !errors.Is(err, ErrBusy) {
			if f != nil {
				f.Close()
			}
			t.Fatalf("a held owner lock: %v", err)
		}
	}
	if after := sec90ImportOpen(t); after > before {
		t.Errorf("%d descriptors open before 20 busy locks, %d after", before, after)
	}
}

// SEC-90 slice 5f: the reference proof reads the references in name order,
// as the path form's listing did: a busy reference named first is the
// answer even when a later one is not a record, whatever the directory
// order.
func TestSEC90Slice5fReferencesReadInNameOrder(t *testing.T) {
	for range 3 {
		for _, path := range []bool{false, true} {
			x := newSEC90Fleet(t, sec90FleetUnprepared, path)
			// The owner's reference (aaaa…) sorts first and is busy (no
			// prepared record); 50 later names are not records.
			for i := range 50 {
				if err := os.WriteFile(filepath.Join(x.refsDir(), fmt.Sprintf("f%031x.json", i)), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := x.references(); !errors.Is(err, ErrBusy) {
				t.Fatalf("path %v: references %v, want the first one's ErrBusy", path, err)
			}
		}
	}
}

// SEC-90 slice 5f: every operation closes the descriptors it opens. The
// garbage collector is off while descriptors are counted, so an *os.File
// left to its finalizer counts as a leak.
func TestSEC90Slice5fClosesDescriptors(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	count := func(t *testing.T, call func() error, refused bool) {
		t.Helper()
		gc := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(gc)
		before := sec90ImportOpen(t)
		for range 20 {
			if err := call(); (err != nil) != refused {
				t.Fatalf("call: %v (refusal expected: %v)", err, refused)
			}
		}
		if after := sec90ImportOpen(t); after > before {
			t.Errorf("%d descriptors open before 20 calls, %d after", before, after)
		}
	}
	for _, op := range sec90FleetOps() {
		t.Run(op.name, func(t *testing.T) {
			_, _, run := op.build(t, false)
			if err := run(); (err != nil) != op.fails {
				t.Fatal(err)
			}
			count(t, run, op.fails)
		})
	}
	// prime runs the operation once before the count: its first call takes
	// the fleet's runtime lock, which the fixture's fleet keeps.
	prime := func(run func() error) func() error {
		_ = run()
		return run
	}
	// Each directory with a check, refused after the operation opened it.
	for _, c := range []struct{ op, which string }{
		{"restore", "fleet"}, {"restore", "references"}, {"restore", "network"}, {"restore-replay", "fleet"}, {"restore-unprepared", "references"}, {"lookup", "fleet"}, {"start-new", "fleet"},
	} {
		t.Run(c.op+"/refused-"+c.which, func(t *testing.T) {
			_, dirs, run := sec90FleetOpNamed(t, c.op).build(t, false)
			if err := os.Chmod(dirs[c.which], 0o720); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(dirs[c.which], 0o700)
			count(t, prime(run), true)
		})
	}
	// Refusals after every directory was opened: a marker that is not a
	// record (the replay, the boot source, Start's check), a reference that
	// is not one, a locked owner (the restore holds the network workspace,
	// the fleet directory, the reference journal and the owner workspace),
	// an owner whose prepared record is missing (the reference proof).
	for _, c := range []struct{ op, record string }{
		{"restore-replay", restoreMarkerName}, {"boot-source", restoreMarkerName}, {"restore-prepared", restorePreparedMarkerName},
	} {
		t.Run(c.op+"/refused-record", func(t *testing.T) {
			x, _, run := sec90FleetOpNamed(t, c.op).build(t, false)
			if err := os.WriteFile(x.marker(c.record), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			count(t, prime(run), true)
		})
	}
	// The restore of an owner interrupted after its clone, repeated: its
	// prepared record is removed after each call, so every call opens the
	// reference journal and the owner workspace, locks the owner and writes
	// again.
	t.Run("restore-unprepared/repeated", func(t *testing.T) {
		x, _, run := sec90FleetOpNamed(t, "restore-unprepared").build(t, false)
		count(t, func() error {
			err := run()
			if e := os.Remove(x.marker(restorePreparedMarkerName)); err == nil && e != nil {
				err = e
			}
			return err
		}, false)
	})
	t.Run("references/refused-record", func(t *testing.T) {
		x, _, run := sec90FleetOpNamed(t, "references").build(t, false)
		if err := os.WriteFile(filepath.Join(x.refsDir(), x.id()+".json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		count(t, prime(run), true)
	})
	t.Run("references/busy", func(t *testing.T) {
		x, _, run := sec90FleetOpNamed(t, "references").build(t, false)
		if err := os.Remove(x.marker(restorePreparedMarkerName)); err != nil {
			t.Fatal(err)
		}
		count(t, prime(run), true)
	})
	t.Run("restore-unprepared/refused-locked", func(t *testing.T) {
		x, _, run := sec90FleetOpNamed(t, "restore-unprepared").build(t, false)
		held, err := persistentProfileLock(x.r.mp)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
		count(t, prime(run), true)
	})
	// A fleet directory that is not the network workspace's child (as the
	// node-held fixtures build one) is pinned below its own parent.
	t.Run("restore/fleet-outside-network", func(t *testing.T) {
		x, _, run := sec90FleetOpNamed(t, "restore-replay").build(t, false)
		elsewhere := filepath.Join(filepath.Dir(x.net), "elsewhere")
		if err := os.Mkdir(elsewhere, 0o700); err != nil {
			t.Fatal(err)
		}
		moved := filepath.Join(elsewhere, "fleet")
		if err := os.Rename(x.fleet, moved); err != nil {
			t.Fatal(err)
		}
		x.f.dir = moved
		delete(x.f.managers, x.id())
		if err := run(); err != nil {
			t.Fatal(err)
		}
		count(t, run, false)
	})
}

// SEC-90 slice 5f: crash consistency is unchanged. Each operation and its
// path form (the base's code, sec90_slice5f_path_forms_linux_test.go) run on
// identical fixtures; their durable traces (every create, write, fsync,
// link, mkdir and directory fsync, the directory each acts on, and the tree
// when it runs) must be equal.
func TestSEC90Slice5fBarriersMatchPathForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, op := range sec90FleetOps() {
		t.Run(op.name, func(t *testing.T) {
			var traces [2][]sec90TraceOp
			var answers [2]error
			for i, path := range []bool{false, true} {
				x, _, run := op.build(t, path)
				traces[i] = sec90Slice5dTrace(t, x.net, func() error {
					answers[i] = run()
					return nil
				})
			}
			if (answers[0] != nil) != op.fails || sec90Kind(answers[0]) != sec90Kind(answers[1]) {
				t.Fatalf("%v (%s), the path form %v (%s)", answers[0], sec90Kind(answers[0]), answers[1], sec90Kind(answers[1]))
			}
			if len(traces[0]) == 0 {
				t.Fatal("no durable operation")
			}
			if !slices.Equal(traces[0], traces[1]) {
				t.Errorf("the durable trace differs from the path form's:\n  product %+v\n  path    %+v", traces[0], traces[1])
			}
		})
	}
	// A new owner workspace, exactly: its mkdir, then the fleet directory's
	// fsync, on the fleet directory the routes were read from.
	t.Run("owner-workspace-exact", func(t *testing.T) {
		x := newSEC90Fleet(t, sec90FleetRouted, false)
		trace := sec90Slice5dTrace(t, x.net, x.lookup)
		var got []string
		for _, op := range trace {
			got = append(got, op.kind+" "+op.label+" "+op.at)
		}
		want := []string{"fsync read:" + x.id() + ".json fleet/" + x.id() + ".json", "dirfsync dir:fleet fleet", "mkdir owner-workspace ", "dirfsync dir:fleet fleet"}
		if !slices.Equal(got, want) {
			t.Errorf("owner workspace trace\n  got  %q\n  want %q", got, want)
		}
	})
}

// sec90Slice5fGuardRules are slice 5f's: the fleet directory, the reference
// journal and the owner workspace, opened only below the pins.
func sec90Slice5fGuardRules() sec90GuardRules {
	return sec90GuardRules{
		journals: map[string]string{
			"snapshotRestoreDirectory": snapshotRestoreDirectory, "fleetDir": "fleet",
		},
		descriptorJournal: map[string]bool{"openPublicationDir": true, "openPublicationTrustedDir": true, "ensurePublicationTrustedDir": true, "mkdirJournalAt": true, "openJournalBeneath": true, "readJournalModeAt": true, "readJournalAt": true, "snapshotWriteAt": true},
		// The other families' readers RestartProfile calls with the owner
		// workspace, by path as before (SEC-90 slice 5b's callees).
		workspaceCallees: map[string]bool{"pinPublicationRoot": true, "checkpointLifecycleFence": true, "checkColdOrigin": true},
		workspaceFields:  map[string]bool{"dir": true},
		extraWorkspaceCallees: map[string]map[string]bool{
			// pinFleet pins the fleet directory's parent and names the fleet
			// directory below it; openFleetAt compares the fleet directory's
			// parent with the pinned network workspace; managerAt names the
			// manager's workspace (its profile) by path, as before.
			"pinFleet": {"filepath.Dir": true, "filepath.Base": true}, "openFleetAt": {"filepath.Dir": true, "filepath.Base": true},
			// The restore names the paired snapshots by path, as before
			// (their family is not this slice's).
			"restoreSnapshot": {"filepath.Join": true},
		},
		// An operation that holds the fleet directory reads the routes,
		// writes a route and builds a manager below it, never through the
		// wrappers that pin it again by path.
		banned: map[string]bool{"f.entries": true, "f.manager": true, "f.writeRoute": true},
		allowedBanned: map[string]map[string]bool{
			"pinFleet": {"openJournalRoot": true},
			// The restore's disks are created in the jail descriptor.
			"cloneSnapshotRestore": {"unix.Openat": true},
		},
	}
}

// sec90Slice5fGuarded are the slice's functions, by file.
var sec90Slice5fGuarded = map[string]map[string]bool{
	"fleet_journal.go":               {"checkFleetPin": true, "openFleetBelow": true, "pinFleet": true, "openFleetAt": true, "entries": true, "entriesAt": true, "writeRoute": true, "writeRouteAt": true, "manager": true, "builtManager": true, "managerAt": true, "managerWithNetworkAt": true, "newFleetManager": true},
	"fleet.go":                       {"StartProfile": true, "RestartProfile": true, "lookup": true},
	"persistent_snapshot_restore.go": {"persistentBootSource": true, "restorePreparedAt": true, "snapshotRestoreReferencesAbsent": true, "snapshotRestorePreparedAt": true, "restoreSnapshot": true, "snapshotRestoreWriteAt": true, "snapshotRestoreUnlinkTornAt": true, "snapshotRestoreTornRouteAt": true, "snapshotRestoreNotStartedAt": true, "snapshotRestoreMayCreateAt": true},
	"persistent_snapshot_linux.go":   {"verifyRestoredPairAt": true, "cloneSnapshotRestore": true},
	"persistent_linux.go":            {"persistentLockAt": true},
	"reboot_retirement_authority.go": {"persistentProfileLockAt": true},
	"publication_import.go":          {"publicationImportManagerAt": true},
}

// SEC-90 slice 5f: the slice's functions use no path primitive of the
// journals: no record is created, read, checked or fsynced, and no directory
// created, checked or listed, by path; none takes a path primitive as a
// value or through a renamed import; the workspace paths and the fleet
// directory's path are given only to the pins (the 5b guard, with this
// slice's directories and helpers).
func TestSEC90Slice5fJournalPathPrimitivesGuard(t *testing.T) {
	fset := token.NewFileSet()
	seen, want := 0, 0
	for file, names := range sec90Slice5fGuarded {
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		found, bad := sec90JournalGuardViolations(fset, f, names, sec90Slice5fGuardRules())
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

// SEC-90 slice 5f: the guard rejects the bypasses of the slice's functions:
// the owner workspace created by path, the fleet directory fsynced by path,
// a restore record read by path, the reference journal listed by path, the
// fleet directory pinned again by path, and the owner locked by path.
func TestSEC90Slice5fJournalPathPrimitivesGuardRejectsBypasses(t *testing.T) {
	const header = "package hostruntime\n\nimport (\n\t\"os\"\n\t\"path/filepath\"\n\n\t\"golang.org/x/sys/unix\"\n)\n\nvar _ = os.Getpid\nvar _ = filepath.Join\nvar _ = unix.Getpid\n\n"
	names := map[string]bool{"managerAt": true, "managerWithNetworkAt": true, "restorePreparedAt": true, "snapshotRestoreReferencesAbsent": true, "entriesAt": true, "restoreSnapshot": true}
	for _, c := range []struct{ name, src string }{
		{"owner workspace by path", `func (f *PersistentFleet) managerAt(fleet *os.File, p Profile) error {
	return os.Mkdir(p.Workspace, 0700)
}`},
		{"fleet fsync by path", `func (f *PersistentFleet) managerAt(fleet *os.File) error {
	return syncDir(f.dir)
}`},
		{"restore record by path", `func restorePreparedAt(ws *os.File, p Profile) error {
	_, e := readJournalMode(filepath.Join(p.Workspace, "restore.json"), true)
	return e
}`},
		{"reference journal listed by path", `func snapshotRestoreReferencesAbsent(network *os.File) error {
	_, e := os.ReadDir(filepath.Join(network.Name(), snapshotRestoreDirectory))
	return e
}`},
		{"fleet pinned again", `func (f *PersistentFleet) entriesAt(dir *os.File) error {
	_, e := openJournalRoot(f.dir)
	return e
}`},
		{"routes read through a pin of their own", `func (f *PersistentFleet) restoreSnapshot() error {
	_, e := f.entries()
	return e
}`},
		{"manager built through a pin of its own", `func (f *PersistentFleet) entriesAt(v fleetEntry) error {
	_, e := f.manager(v)
	return e
}`},
		{"owner locked by path", `func (f *PersistentFleet) restoreSnapshot(m *PersistentManager) error {
	_, e := persistentLock(m.p.Workspace)
	return e
}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "bypass.go", header+c.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			found, bad := sec90JournalGuardViolations(fset, f, names, sec90Slice5fGuardRules())
			if found != 1 || len(bad) == 0 {
				t.Fatalf("guard accepted the bypass (%d functions found)", found)
			}
		})
	}
}

// sec90FleetHolders are the operations that hold a fleet directory: they
// read the routes, write a route and build a manager below it, never
// through the wrappers that pin it again by path.
var sec90FleetHolders = map[string][]string{
	"fleet.go":                       {"StartProfile", "RestartProfile", "lookup"},
	"persistent_snapshot_restore.go": {"restoreSnapshot"},
	"publication_import.go":          {"publicationImportManagerAt", "beginPublicationRestore", "WritePublicationRestoreChunk", "sealPublicationRestore", "StartPublicationRestore"},
	"publication_import_abort.go":    {"AbortPublicationRestore"},
}

// sec90FleetRepins names the calls of the re-pinning wrappers in fn.
func sec90FleetRepins(fset *token.FileSet, fn *ast.FuncDecl) []string {
	var out []string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == "f" && (sel.Sel.Name == "entries" || sel.Sel.Name == "manager" || sel.Sel.Name == "writeRoute") {
				out = append(out, fmt.Sprintf("%s: %s uses f.%s", fset.Position(sel.Pos()), fn.Name.Name, sel.Sel.Name))
			}
		}
		return true
	})
	return out
}

// SEC-90 slice 5f: the operations that hold a fleet directory never pin it
// again (f.entries, f.manager, f.writeRoute), and the guard sees such a call.
func TestSEC90Slice5fFleetRepinGuard(t *testing.T) {
	fset := token.NewFileSet()
	seen := 0
	for file, names := range sec90FleetHolders {
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil && slices.Contains(names, fn.Name.Name) {
				seen++
				for _, bad := range sec90FleetRepins(fset, fn) {
					t.Error(bad)
				}
			}
		}
	}
	want := 0
	for _, names := range sec90FleetHolders {
		want += len(names)
	}
	if seen != want {
		t.Fatalf("found %d of the %d operations: the table is stale", seen, want)
	}
	src := "package hostruntime\n\nfunc (f *PersistentFleet) StartProfile() { f.entries(); f.manager(fleetEntry{}); f.writeRoute(\"\", fleetEntry{}) }\n"
	bypass, err := parser.ParseFile(fset, "bypass.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if got := sec90FleetRepins(fset, bypass.Decls[0].(*ast.FuncDecl)); len(got) != 3 {
		t.Fatalf("the guard saw %d of 3 re-pins: %v", len(got), got)
	}
}

// SEC-90 slice 5f: a fleet directory exchanged with a relative symlink that
// stays beneath the network workspace (RESOLVE_BENEATH alone would not
// refuse it) is never followed: no route is read, and no owner workspace
// created, through it.
func TestSEC90FleetRefusesSymlinkBeneathNetworkWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	x := newSEC90Fleet(t, sec90FleetRouted, false)
	other := x.fleet + "-other"
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	alt := filepath.Join(x.net, "alt")
	if err := os.Symlink(filepath.Base(other), alt); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	if bad := hostpathtest.ExchangeLoop(t, x.fleet, alt, 2*time.Second, func() string {
		mu.Lock()
		defer mu.Unlock()
		err := x.lookup()
		x.forget()
		if err != nil && !sec65Recovery(err) {
			return "untyped refusal: " + err.Error()
		}
		if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
			return "created an owner workspace through a symlink beneath the network workspace"
		}
		return ""
	}); bad != "" {
		t.Fatal(bad)
	}
}

// SEC-90 slice 5f: a new restore of an owner whose workspace another holder locks
// (exclusively or shared) once the fleet created it (fleetManagerHook runs
// after the mkdirat and before the restore's own lock; no Inspect runs on
// this path) must be busy at the restore's own owner lock without writing
// restore.json.
func TestSEC90Slice5fRestoreOwnLockIsTheOwnerWorkspace(t *testing.T) {
	for _, how := range []int{unix.LOCK_EX, unix.LOCK_SH} {
		x := newSEC90Fleet(t, sec90FleetNone, false)
		var held *os.File
		fleetManagerHook = func(ctx context.Context, p Profile) (*PersistentManager, error) {
			f, err := os.Open(p.Workspace)
			if err != nil {
				return nil, err
			}
			if err = unix.Flock(int(f.Fd()), how|unix.LOCK_NB); err != nil {
				f.Close()
				return nil, err
			}
			held = f
			return sec90FleetManager(ctx, p)
		}
		err := x.restore()
		if held == nil {
			t.Fatalf("lock %d: the manager hook did not run: %v", how, err)
		}
		held.Close()
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("lock %d: a restore of a locked owner workspace: %v, want ErrBusy", how, err)
		}
		if _, err := os.Lstat(x.marker(restoreMarkerName)); !os.IsNotExist(err) {
			t.Fatalf("lock %d: a restore of a locked owner wrote restore.json: %v", how, err)
		}
	}
}
