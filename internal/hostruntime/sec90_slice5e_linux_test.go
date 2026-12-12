//go:build linux

package hostruntime

// SEC-90 slice 5e: the publication import and its abort act below
// descriptors. Every operation pins the network workspace once and opens the
// fleet directory, the owner workspace, the allocation journal, the abort
// journal and the lifecycle journal below that pin; it reads, creates,
// links, lists and fsyncs below them. The writers race in writer mode and the
// readers in reader mode; each operation is checked with the opened
// directory moved away inside the call (publicationJournalOpenedHook), on
// its descriptor checks against its path form, with a descriptor count with
// the garbage collector off, and its durable trace is compared with its path
// form's (sec90_slice5e_path_forms_linux_test.go).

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
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// The fixture's stages.
const (
	// sec90ImportNone: the network workspace and an empty fleet directory.
	sec90ImportNone = "none"
	// sec90ImportRoute: the owner's route and an empty owner workspace (both
	// writers publish the route first).
	sec90ImportRoute = "route"
	// sec90ImportBegun: Begin done (the markers and a complete allocation).
	sec90ImportBegun = "begun"
	// sec90ImportStarted: begun, and the pair written: ready to seal.
	sec90ImportStarted = "started"
	// sec90ImportSealed: sealed (the prepared markers).
	sec90ImportSealed = "sealed"
	// sec90ImportAborted: begun, then aborted (closing record, pair removed,
	// receipt).
	sec90ImportAborted = "aborted"
)

// sec90ImportRequested is the fixed request time of the fixture's aborts,
// so two fixtures write the same closing record.
var sec90ImportRequested = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// sec90Import is a publication import fixture on inventoryRestore's fleet
// (a root-owned network workspace below /root): one owner, its import spec,
// and the paths of the directories the operations pin and open. path selects
// the path forms.
type sec90Import struct {
	r                *inventoryRestore
	f                *PersistentFleet
	s                PublicationRestoreSpec
	net, fleet, ws   string
	path             bool
	genuineAborts    *os.File
	genuineFleet     *os.File
	genuineWorkspace *os.File
}

func newSEC90Import(t *testing.T, stage string, path bool) *sec90Import {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	r := newInventoryRestore(t)
	x := &sec90Import{r: r, f: r.fleet, s: r.spec, net: r.root, fleet: r.fleet.dir, ws: r.mp.Workspace, path: path}
	if err := os.MkdirAll(x.fleet, 0o700); err != nil {
		t.Fatal(err)
	}
	switch stage {
	case sec90ImportNone:
	case sec90ImportRoute:
		r.route(t)
	case sec90ImportBegun, sec90ImportStarted, sec90ImportSealed, sec90ImportAborted:
		r.importBegin(t, "")
		if stage == sec90ImportStarted || stage == sec90ImportSealed {
			r.started(t)
		}
		if stage == sec90ImportSealed {
			if _, err := x.f.SealPublicationRestore(context.Background(), x.s); err != nil {
				t.Fatal("seal", err)
			}
		}
		if stage == sec90ImportAborted {
			if _, err := x.f.AbortPublicationRestore(context.Background(), x.abortCommand()); err != nil {
				t.Fatal("abort", err)
			}
		}
	default:
		t.Fatalf("stage %q", stage)
	}
	x.genuineFleet = sec90Genuine(t, x.fleet)
	return x
}

func (x *sec90Import) abortsDir() string     { return filepath.Join(x.net, publicationAbortsName) }
func (x *sec90Import) allocationDir() string { return filepath.Join(x.ws, publicationAllocationName) }
func (x *sec90Import) persistentDir() string { return filepath.Join(x.ws, persistentJournalName) }
func (x *sec90Import) id() string            { return x.s.Restore.OperationID }
func (x *sec90Import) routePath() string     { return filepath.Join(x.fleet, x.id()+".json") }
func (x *sec90Import) marker(name string) string {
	return filepath.Join(x.ws, name)
}
func (x *sec90Import) jail() string {
	return filepath.Join(x.ws, "persistent-disks", x.id(), "jails", "firecracker", x.id(), "root")
}

// mkdirs creates the named directories of the fixture (empty, 0700).
func (x *sec90Import) mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.Mkdir(d, 0o700); err != nil && !os.IsExist(err) {
			t.Fatal(err)
		}
	}
}

func (x *sec90Import) abortCommand() PublicationImportAbort {
	return PublicationImportAbort{Spec: x.s, AbortOperationID: strings.Repeat("7", 32), RequestedAt: sec90ImportRequested}
}

func (x *sec90Import) route() fleetEntry {
	shape := x.r.q.FleetProfile.RuntimeProfile
	return fleetEntry{RuntimeProfile: shape, RuntimeProfileSHA256: shape.SHA256(), Version: 1, Owner: x.id(), OperationID: x.id(), CommandSHA256: x.r.record.Spec.CommandSHA256, ProfileSHA256: profileHash(x.r.q.FleetProfile), NetworkMode: "isolated_no_nic", RuntimeUID: 65536, RuntimeGID: 65536, RestoreManifestSHA256: x.r.record.Spec.ManifestSHA256}
}

// The operations, in their product or path form.

func (x *sec90Import) lookup() error {
	var st PublicationImportStatus
	var found bool
	var err error
	if x.path {
		st, found, err = x.f.sec90PathLookupPublicationRestore(context.Background(), x.s)
	} else {
		st, found, err = x.f.LookupPublicationRestore(context.Background(), x.s)
	}
	if err == nil && (!found || !st.ValidFor(x.s)) {
		return fmt.Errorf("lookup: found %v, state %q", found, st.State)
	}
	return err
}

func (x *sec90Import) beginWith(boundary func(string) error) error {
	var err error
	if x.path {
		_, err = x.f.sec90PathBeginPublicationRestore(context.Background(), x.s, boundary)
	} else {
		_, err = x.f.beginPublicationRestore(context.Background(), x.s, boundary)
	}
	return err
}

func (x *sec90Import) begin() error { return x.beginWith(nil) }

// routeAlias publishes the import's route as Begin does for an import with
// no route (writeImportRoute below the fleet directory opened beneath the
// pinned network workspace; its path form publicationAdmissionWrite into the
// fleet directory by path). Begin itself needs a launchable profile before
// it gets there (acquireRuntime), which this fixture does not have.
func (x *sec90Import) routeAlias() error {
	v := x.route()
	if x.path {
		return sec90PathPublicationAdmissionWrite(x.f.dir, x.id()+".json", v)
	}
	network, err := x.f.pinPublicationNetwork()
	if err != nil {
		return err
	}
	defer network.Close()
	// The fleet directory is opened below the pinned network workspace
	// without a check: Begin reads the routes (entriesAt, which checks it)
	// before it publishes the alias; the alias alone is checked as the
	// record writer checks its directory.
	fleet, err := openPublicationDir(network, filepath.Base(x.f.dir))
	if err != nil {
		return err
	}
	defer fleet.Close()
	return x.f.writeImportRoute(fleet, x.id(), v)
}

func (x *sec90Import) chunk() error {
	if x.path {
		return x.f.sec90PathWritePublicationRestoreChunk(context.Background(), x.s, "root", 0, inventoryRestoreDisk)
	}
	return x.f.WritePublicationRestoreChunk(context.Background(), x.s, "root", 0, inventoryRestoreDisk)
}

func (x *sec90Import) seal() error {
	var st PublicationImportStatus
	var err error
	if x.path {
		st, err = x.f.sec90PathSealPublicationRestore(context.Background(), x.s, sec90PathPublicationAdmissionWrite)
	} else {
		st, err = x.f.SealPublicationRestore(context.Background(), x.s)
	}
	if err == nil && st.State != "prepared" {
		return fmt.Errorf("seal: state %q", st.State)
	}
	return err
}

func (x *sec90Import) abort() error {
	a := x.abortCommand()
	var r PublicationImportAbortReceipt
	var err error
	if x.path {
		r, err = x.f.sec90PathAbortPublicationRestore(context.Background(), a)
	} else {
		r, err = x.f.AbortPublicationRestore(context.Background(), a)
	}
	if err == nil && !r.ValidFor(a) {
		return errors.New("abort: invalid receipt")
	}
	return err
}

// abortLookup reads the abort journal through the fleet's reader
// (readPublicationImportAborts, pinned by path) and requires the receipt.
func (x *sec90Import) abortLookup() error {
	a := x.abortCommand()
	var states map[string]publicationImportAbortState
	var err error
	if x.path {
		states, err = sec90PathReadPublicationImportAborts(x.f.p.Workspace)
	} else {
		r, found, e := x.f.LookupPublicationRestoreAbort(context.Background(), a)
		if e == nil && (!found || !r.ValidFor(a)) {
			return errors.New("abort lookup: no receipt")
		}
		return e
	}
	if err == nil {
		if s, ok := states[x.id()]; !ok || s.Receipt == nil || !s.Receipt.ValidFor(a) {
			return errors.New("abort lookup: no receipt")
		}
	}
	return err
}

// settled is the accounting's proof that the aborted import left nothing.
func (x *sec90Import) settled() error {
	if x.path {
		return x.f.sec90PathPublicationAbortSettled(x.route(), x.s)
	}
	return x.f.publicationAbortSettled(x.route(), x.s)
}

// sec90ImportOp is one of the slice's operations on a fresh fixture with the
// directories it pins, opens or checks; run is the operation (a one-shot
// writer runs once on its fixture).
type sec90ImportOp struct {
	name  string
	build func(t *testing.T, path bool) (x *sec90Import, dirs map[string]string, run func() error)
}

func sec90ImportOps() []sec90ImportOp {
	op := func(name, stage string, which []string, prepare func(t *testing.T, x *sec90Import), run func(x *sec90Import) error) sec90ImportOp {
		return sec90ImportOp{name, func(t *testing.T, path bool) (*sec90Import, map[string]string, func() error) {
			x := newSEC90Import(t, stage, path)
			if prepare != nil {
				prepare(t, x)
			}
			all := map[string]string{"network": x.net, "fleet": x.fleet, "workspace": x.ws, "allocation": x.allocationDir(), "aborts": x.abortsDir(), "persistent": x.persistentDir()}
			dirs := map[string]string{}
			for _, w := range which {
				dirs[w] = all[w]
			}
			return x, dirs, func() error { return run(x) }
		}}
	}
	// emptyJournals gives the operation an empty abort journal (its fence
	// and its abort read it) and, when the owner workspace exists, an empty
	// lifecycle journal (the abort's never-started proof checks it).
	emptyJournals := func(t *testing.T, x *sec90Import) {
		x.mkdirs(t, x.abortsDir())
		if _, err := os.Lstat(x.ws); err == nil {
			x.mkdirs(t, x.persistentDir())
		}
	}
	return []sec90ImportOp{
		op("lookup", sec90ImportSealed, []string{"network", "fleet", "workspace"}, nil, (*sec90Import).lookup),
		// A new import of a routed owner: the markers, an allocation journal
		// (created empty here, so its checks are made) and the pair.
		op("begin", sec90ImportRoute, []string{"network", "fleet", "workspace", "allocation", "aborts"}, func(t *testing.T, x *sec90Import) {
			emptyJournals(t, x)
			x.mkdirs(t, x.allocationDir())
		}, (*sec90Import).begin),
		op("begin-replay", sec90ImportBegun, []string{"network", "fleet", "workspace", "allocation", "aborts"}, emptyJournals, (*sec90Import).begin),
		op("route-alias", sec90ImportNone, []string{"network", "fleet"}, nil, (*sec90Import).routeAlias),
		op("chunk", sec90ImportBegun, []string{"network", "fleet", "workspace", "aborts"}, emptyJournals, (*sec90Import).chunk),
		op("seal", sec90ImportStarted, []string{"network", "fleet", "workspace", "aborts"}, emptyJournals, (*sec90Import).seal),
		op("abort", sec90ImportBegun, []string{"network", "fleet", "workspace", "allocation", "aborts", "persistent"}, emptyJournals, (*sec90Import).abort),
		op("abort-unrouted", sec90ImportNone, []string{"network", "aborts"}, emptyJournals, (*sec90Import).abort),
		op("abort-lookup", sec90ImportAborted, []string{"network", "aborts"}, nil, (*sec90Import).abortLookup),
		op("settled", sec90ImportAborted, []string{"network", "fleet", "workspace", "persistent"}, emptyJournals, (*sec90Import).settled),
	}
}

func sec90ImportOpNamed(t *testing.T, name string) sec90ImportOp {
	t.Helper()
	for _, o := range sec90ImportOps() {
		if o.name == name {
			return o
		}
	}
	t.Fatalf("no operation %s", name)
	return sec90ImportOp{}
}

// sec90ImportTree is the names below the network workspace and the bytes of
// the slice's records that two fixtures write alike: what two fixtures that
// ran the same operation must hold alike. Other files are named only: the
// fixture's routes and profile binding name its profile, whose digest covers
// the fixture's own path, allocation records and the seals name inodes, and
// the receipt a time.
func sec90ImportTree(t *testing.T, x *sec90Import) map[string]string {
	t.Helper()
	out := map[string]string{}
	for k, v := range sec90Tree(t, x.net) {
		switch base := filepath.Base(k); {
		case strings.HasSuffix(k, "/"), strings.HasSuffix(base, ".closing.json"):
		case base == "publication-import.json", base == "publication-import-prepared.json", base == "restore.json", base == "restore-prepared.json":
		default:
			v = "*"
		}
		out[k] = v
	}
	return out
}

// sec90ImportTreeDiff names the entries two trees hold differently.
func sec90ImportTreeDiff(a, b map[string]string) []string {
	var out []string
	for k, v := range a {
		if w, ok := b[k]; !ok {
			out = append(out, "-"+k)
		} else if v != w {
			out = append(out, "~"+k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, "+"+k)
		}
	}
	slices.Sort(out)
	return out
}

// sec90ImportOther is a second, valid import spec (another owner): its route
// and its abort are the records the races target in the fleet directory and
// the abort journal.
func (x *sec90Import) other(t *testing.T) PublicationRestoreSpec {
	t.Helper()
	b := x.s
	id := strings.Repeat("c", 32)
	b.Restore.OperationID, b.Restore.Identity.OperationID = id, id
	if !b.Valid() {
		t.Fatal("second import spec")
	}
	return b
}

// plantOtherRoute publishes the other owner's route (a valid fleet record
// whose owner has no workspace yet).
func (x *sec90Import) plantOtherRoute(t *testing.T) string {
	t.Helper()
	b := x.other(t)
	v := x.route()
	v.Owner, v.OperationID, v.RuntimeUID, v.RuntimeGID = b.Restore.OperationID, b.Restore.OperationID, 65537, 65537
	inventoryJSON(t, x.net, filepath.Join("fleet", b.Restore.OperationID+".json"), v)
	return filepath.Join(x.fleet, b.Restore.OperationID+".json")
}

// plantOtherAbort aborts the other import (never begun): its closing record
// and receipt in the abort journal.
func (x *sec90Import) plantOtherAbort(t *testing.T) string {
	t.Helper()
	a := PublicationImportAbort{Spec: x.other(t), AbortOperationID: strings.Repeat("8", 32), RequestedAt: sec90ImportRequested}
	if _, err := x.f.AbortPublicationRestore(context.Background(), a); err != nil {
		t.Fatal("other abort", err)
	}
	return filepath.Join(x.abortsDir(), a.Spec.Restore.OperationID+".closing.json")
}

// base is the race layout's base: the network workspace's parent, which no
// reader lists (the fleet directory and the network workspace refuse or
// count foreign entries).
func (x *sec90Import) base() string { return filepath.Dir(x.net) }

func sec90Slice5eWriters() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		// The import's route alias, published below the fleet directory
		// opened beneath the pinned network workspace, and collected after
		// each call.
		{Name: "import-route", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			x := newSEC90Import(t, sec90ImportNone, false)
			target := x.plantOtherRoute(t)
			return hostpathtest.Record{Root: x.net, Target: target, Refused: sec65Recovery, Writes: true, Read: func() error {
				err := x.routeAlias()
				sec90Collect(x.genuineFleet, x.id()+".json")
				return err
			}}
		}},
		// Begin's replay of a receiving import: the seals and the complete
		// record are collected before each call, so every call publishes
		// them again below the owner workspace and its allocation journal.
		{Name: "import-allocation", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			x := newSEC90Import(t, sec90ImportBegun, false)
			ws, alloc := sec90Genuine(t, x.ws), sec90Genuine(t, x.allocationDir())
			return hostpathtest.Record{Root: x.ws, Base: x.base(), Target: filepath.Join(x.allocationDir(), allocationName(1, "intent")), Refused: sec65Recovery, Writes: true, Read: func() error {
				sec90Collect(ws, "publication-import-disks.json")
				sec90Collect(alloc, allocationName(1, "complete"))
				return x.begin()
			}}
		}},
		// The seal: its prepared markers are collected after each call.
		{Name: "import-seal", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			x := newSEC90Import(t, sec90ImportStarted, false)
			ws := sec90Genuine(t, x.ws)
			return hostpathtest.Record{Root: x.ws, Base: x.base(), Target: x.marker("publication-import.json"), Refused: sec65Recovery, Writes: true, Read: func() error {
				err := x.seal()
				sec90Collect(ws, "restore-prepared.json", "publication-import-prepared.json")
				return err
			}}
		}},
		// The abort of an unrouted import: its closing record and receipt
		// are collected after each call.
		{Name: "import-abort", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			x := newSEC90Import(t, sec90ImportNone, false)
			target := x.plantOtherAbort(t)
			aborts := sec90Genuine(t, x.abortsDir())
			return hostpathtest.Record{Root: x.net, Target: target, Refused: sec65Recovery, Writes: true, Read: func() error {
				err := x.abort()
				sec90Collect(aborts, x.id()+".closing.json", x.id()+".receipt.json")
				return err
			}}
		}},
	}
}

func sec90Slice5eReaders() []hostpathtest.Reader {
	owner := func(stage string, target func(x *sec90Import) string, read func(x *sec90Import) error, prepare func(t *testing.T, x *sec90Import)) func(t *testing.T) hostpathtest.Record {
		return func(t *testing.T) hostpathtest.Record {
			x := newSEC90Import(t, stage, false)
			if prepare != nil {
				prepare(t, x)
			}
			return hostpathtest.Record{Root: x.ws, Base: x.base(), Target: target(x), Refused: sec65Recovery, Read: func() error { return read(x) }}
		}
	}
	return []hostpathtest.Reader{
		{Name: "import-lookup", NeedsRoot: true, Build: owner(sec90ImportSealed, func(x *sec90Import) string { return x.marker("publication-import.json") }, (*sec90Import).lookup, nil)},
		// A replay of a complete Begin publishes nothing new.
		{Name: "import-begin-replay", NeedsRoot: true, Build: owner(sec90ImportBegun, func(x *sec90Import) string {
			return filepath.Join(x.allocationDir(), allocationName(1, "complete"))
		}, (*sec90Import).begin, nil)},
		// The chunk rewrites the bytes it wrote first (the tree is unchanged).
		{Name: "import-chunk", NeedsRoot: true, Build: owner(sec90ImportBegun, func(x *sec90Import) string { return x.marker("publication-import-disks.json") }, (*sec90Import).chunk, func(t *testing.T, x *sec90Import) {
			if err := x.chunk(); err != nil {
				t.Fatal(err)
			}
		})},
		{Name: "import-settled", NeedsRoot: true, Build: owner(sec90ImportAborted, func(x *sec90Import) string { return filepath.Join(x.jail(), "root.ext4") }, (*sec90Import).settled, func(t *testing.T, x *sec90Import) {
			x.mkdirs(t, x.persistentDir())
		})},
		{Name: "import-abort-lookup", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			x := newSEC90Import(t, sec90ImportAborted, false)
			return hostpathtest.Record{Root: x.net, Target: filepath.Join(x.abortsDir(), x.id()+".receipt.json"), Refused: sec65Recovery, Read: x.abortLookup}
		}},
	}
}

// No slice 5e writer or reader is a known loser: each pins its directories
// once and acts below them.
func TestSEC90AncestorAndRootRacesAgainstPublicationImportWriters(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice5eWriters(), nil)
}

func TestSEC90AncestorAndRootRacesAgainstPublicationImportReaders(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice5eReaders(), nil)
}

// sec90OnImportOpen installs publicationJournalOpenedHook: the first time a
// product call pins or opens the directory named opened, the directory move
// is renamed to move+"-opened" and, when build is set, build makes a new
// tree at move from the moved one. It returns the moved path.
func sec90OnImportOpen(t *testing.T, opened, move string, build func(moved string)) string {
	t.Helper()
	moved := move + "-opened"
	var once sync.Once
	publicationJournalOpenedHook = func(d *os.File) {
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
	t.Cleanup(func() { publicationJournalOpenedHook = nil })
	return moved
}

// sec90ImportRecords names every record below dir, relative to dir, for a
// copy that garbles them.
func sec90ImportRecords(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	for k := range sec90Tree(t, dir) {
		if strings.HasSuffix(k, ".json") {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// sec90ImportHolds fails unless each relative name is a record below dir.
func sec90ImportHolds(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, n := range names {
		if st, err := os.Lstat(filepath.Join(dir, n)); err != nil || !st.Mode().IsRegular() {
			t.Errorf("%s does not hold %s: %v", dir, n, err)
		}
	}
}

// SEC-90 slice 5e: every operation acts below the directory it opened. The
// opened directory (or the pinned network workspace) is moved away inside
// the call; a copy takes its path ("replaced": its records are not records
// where a read by path would notice, or the record that decides the answer
// is missing from it) or nothing does ("missing"). The operation must give
// its answer from the moved tree, leave the tree at the path as it was, and
// make no barrier on it.
func TestSEC90Slice5eActsBelowOpenedDirectory(t *testing.T) {
	both := []string{"replaced", "missing"}
	replaced := []string{"replaced"}
	type moveCase struct {
		name, op, stage string
		phases          []string
		// opened is the directory whose open moves, move the path moved
		// (opened or one of its ancestors); garbage the records a
		// replacement garbles and drop the ones it drops (relative to move);
		// check checks the moved tree.
		opened, move func(x *sec90Import) string
		garbage      func(t *testing.T, x *sec90Import) []string
		drop         func(x *sec90Import) []string
		prepare      func(t *testing.T, x *sec90Import)
		check        func(t *testing.T, x *sec90Import, moved string)
		// epilogue is set for the operations that end with the fleet's
		// accounting (releaseIdle): it reads the fleet directory and the
		// abort journal again through their own pins by path, as every
		// fleet reader does, so it may fsync the copy at the path after the
		// call's own work. Those cases check the trees, not the barriers.
		epilogue bool
	}
	ws := func(x *sec90Import) string { return x.ws }
	net := func(x *sec90Import) string { return x.net }
	fleet := func(x *sec90Import) string { return x.fleet }
	alloc := (*sec90Import).allocationDir
	aborts := (*sec90Import).abortsDir
	persistent := (*sec90Import).persistentDir
	records := func(dir func(x *sec90Import) string) func(t *testing.T, x *sec90Import) []string {
		return func(t *testing.T, x *sec90Import) []string { return sec90ImportRecords(t, dir(x)) }
	}
	// relRecords garbles every record below dir, named relative to move.
	netRecords := func(t *testing.T, x *sec90Import) []string {
		var out []string
		for _, n := range sec90ImportRecords(t, x.ws) {
			r, _ := filepath.Rel(x.net, filepath.Join(x.ws, n))
			out = append(out, r)
		}
		return append(out, filepath.Join(publicationAbortsName, x.id()+".closing.json"))
	}
	relRecords := func(dir, move func(x *sec90Import) string) func(t *testing.T, x *sec90Import) []string {
		return func(t *testing.T, x *sec90Import) []string {
			var out []string
			for _, n := range sec90ImportRecords(t, dir(x)) {
				r, _ := filepath.Rel(move(x), filepath.Join(dir(x), n))
				out = append(out, r)
			}
			return out
		}
	}
	begun := func(t *testing.T, x *sec90Import, moved string) {
		sec90ImportHolds(t, moved, "publication-import.json", "restore.json", "publication-import-disks.json", filepath.Join(publicationAllocationName, allocationName(1, "intent")), filepath.Join(publicationAllocationName, allocationName(1, "complete")))
	}
	journals := func(t *testing.T, x *sec90Import) {
		x.mkdirs(t, x.abortsDir())
		if _, err := os.Lstat(x.ws); err == nil {
			x.mkdirs(t, x.persistentDir())
		}
	}
	cases := []moveCase{
		{name: "lookup-workspace", op: "lookup", stage: sec90ImportSealed, phases: replaced, opened: ws, move: ws, garbage: records(ws)},
		// A seal that stopped after restore-prepared.json: the import is
		// prepared by that record, which the copy garbles.
		{name: "lookup-unsealed-receipt", op: "lookup", stage: sec90ImportSealed, phases: replaced, opened: ws, move: ws, garbage: records(ws), prepare: func(t *testing.T, x *sec90Import) {
			if err := os.Remove(x.marker("publication-import-prepared.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "lookup-network", op: "lookup", stage: sec90ImportSealed, phases: replaced, opened: net, move: net, garbage: relRecords(ws, net)},
		// A new import: the workspace moves when Begin opens it below the
		// fleet directory; the markers and the allocation land in it.
		// The copy holds a restore.json that is not a record: a restore
		// check by path would refuse.
		{name: "begin-workspace", op: "begin", stage: sec90ImportRoute, phases: replaced, opened: ws, move: ws, prepare: journals, garbage: func(t *testing.T, x *sec90Import) []string { return []string{"restore.json"} }, check: func(t *testing.T, x *sec90Import, moved string) { begun(t, x, moved) }},
		// The allocation journal is created and opened below the pinned
		// workspace; its records land in the directory opened.
		{name: "begin-allocation-created", op: "begin", stage: sec90ImportRoute, phases: both, opened: alloc, move: alloc, prepare: func(t *testing.T, x *sec90Import) {
			if err := os.Remove(x.allocationDir()); err != nil {
				t.Fatal(err)
			}
		}, check: func(t *testing.T, x *sec90Import, moved string) {
			sec90ImportHolds(t, moved, allocationName(1, "intent"), allocationName(1, "complete"))
		}},
		{name: "begin-replay-allocation", op: "begin-replay", stage: sec90ImportBegun, phases: both, opened: alloc, move: alloc, garbage: records(alloc), prepare: journals},
		{name: "route-alias-fleet", op: "route-alias", stage: sec90ImportNone, phases: both, opened: fleet, move: fleet, check: func(t *testing.T, x *sec90Import, moved string) {
			sec90ImportHolds(t, moved, x.id()+".json")
		}},
		{name: "route-alias-network", op: "route-alias", stage: sec90ImportNone, phases: replaced, opened: net, move: net, check: func(t *testing.T, x *sec90Import, moved string) {
			sec90ImportHolds(t, moved, filepath.Join("fleet", x.id()+".json"))
		}},
		{name: "chunk-workspace", op: "chunk", stage: sec90ImportBegun, phases: replaced, opened: ws, move: ws, garbage: records(ws), prepare: journals, check: func(t *testing.T, x *sec90Import, moved string) {
			rel, _ := filepath.Rel(x.ws, filepath.Join(x.jail(), "root.ext4"))
			if raw, err := os.ReadFile(filepath.Join(moved, rel)); err != nil || string(raw) != string(inventoryRestoreDisk) {
				t.Errorf("the chunk did not land in the moved workspace: %q %v", raw, err)
			}
		}},
		// The network workspace moves at the operation's pin, before its
		// abort fence: the fence, the routes (SEC-90 slice 5f) and the owner
		// workspace are read below that pin, not pinned again by path, so
		// the copy at the path (its owner records garbled, and a closing
		// record that is not one in its abort journal) is never read. The
		// fleet's accounting (releaseIdle) reads the copy through pins of
		// its own: those cases check the trees.
		{name: "begin-replay-network", op: "begin-replay", stage: sec90ImportBegun, phases: replaced, opened: net, move: net, garbage: netRecords, prepare: journals, epilogue: true},
		{name: "chunk-network", op: "chunk", stage: sec90ImportBegun, phases: replaced, opened: net, move: net, garbage: netRecords, prepare: journals, epilogue: true, check: func(t *testing.T, x *sec90Import, moved string) {
			rel, _ := filepath.Rel(x.net, filepath.Join(x.jail(), "root.ext4"))
			if raw, err := os.ReadFile(filepath.Join(moved, rel)); err != nil || string(raw) != string(inventoryRestoreDisk) {
				t.Errorf("the chunk did not land in the moved workspace: %q %v", raw, err)
			}
		}},
		{name: "seal-network", op: "seal", stage: sec90ImportStarted, phases: replaced, opened: net, move: net, garbage: netRecords, prepare: journals, epilogue: true, check: func(t *testing.T, x *sec90Import, moved string) {
			rel, _ := filepath.Rel(x.net, x.ws)
			sec90ImportHolds(t, filepath.Join(moved, rel), "restore-prepared.json", "publication-import-prepared.json")
		}},
		{name: "seal-workspace", op: "seal", stage: sec90ImportStarted, phases: replaced, opened: ws, move: ws, garbage: records(ws), prepare: journals, check: func(t *testing.T, x *sec90Import, moved string) {
			sec90ImportHolds(t, moved, "restore-prepared.json", "publication-import-prepared.json")
		}},
		// The abort reads the abort journal, writes its closing record and
		// receipt there, and removes the pair below the workspace it checked.
		{name: "abort-aborts-created", op: "abort", stage: sec90ImportBegun, phases: both, opened: aborts, move: aborts, epilogue: true, prepare: func(t *testing.T, x *sec90Import) {
			if err := os.Remove(x.abortsDir()); err != nil {
				t.Fatal(err)
			}
		}, check: func(t *testing.T, x *sec90Import, moved string) {
			sec90ImportHolds(t, moved, x.id()+".closing.json", x.id()+".receipt.json")
		}},
		{name: "abort-network", op: "abort", stage: sec90ImportBegun, phases: replaced, opened: net, move: net, garbage: relRecords(ws, net), prepare: journals, epilogue: true, check: func(t *testing.T, x *sec90Import, moved string) {
			sec90ImportHolds(t, moved, filepath.Join(publicationAbortsName, x.id()+".closing.json"), filepath.Join(publicationAbortsName, x.id()+".receipt.json"))
		}},
		{name: "abort-workspace", op: "abort", stage: sec90ImportBegun, phases: replaced, opened: ws, move: ws, garbage: records(ws), prepare: journals, epilogue: true, check: func(t *testing.T, x *sec90Import, moved string) {
			rel, _ := filepath.Rel(x.ws, x.jail())
			if names := sec90DirNames(t, filepath.Join(moved, rel)); len(names) != 0 {
				t.Errorf("the abort left the moved workspace's pair: %v", names)
			}
		}},
		{name: "abort-lookup-aborts", op: "abort-lookup", stage: sec90ImportAborted, phases: replaced, opened: aborts, move: aborts, garbage: records(aborts)},
		{name: "settled-workspace", op: "settled", stage: sec90ImportAborted, phases: replaced, opened: ws, move: ws, prepare: journals, garbage: func(t *testing.T, x *sec90Import) []string {
			rel, _ := filepath.Rel(x.ws, filepath.Join(x.jail(), "root.ext4"))
			return []string{rel}
		}},
		// An abort of an import whose seals were not written removes the pair
		// through its allocation journal: the jail is opened below the
		// workspace it holds, not the copy's (whose pair is another inode).
		{name: "abort-workspace-unsealed", op: "abort", stage: sec90ImportBegun, phases: replaced, opened: ws, move: ws, garbage: records(ws), epilogue: true, prepare: func(t *testing.T, x *sec90Import) {
			journals(t, x)
			for _, n := range []string{x.marker("publication-import-disks.json"), filepath.Join(x.allocationDir(), allocationName(1, "complete"))} {
				if err := os.Remove(n); err != nil {
					t.Fatal(err)
				}
			}
		}, check: func(t *testing.T, x *sec90Import, moved string) {
			rel, _ := filepath.Rel(x.ws, x.jail())
			if names := sec90DirNames(t, filepath.Join(moved, rel)); len(names) != 0 {
				t.Errorf("the abort left the moved workspace's pair: %v", names)
			}
			sec90ImportHolds(t, moved, filepath.Join(publicationAllocationName, allocationName(1, "retired")))
		}},
		// The accounting's proof pins the fleet directory's parent: the copy
		// at its path holds a disk in the pair's jail.
		{name: "settled-network", op: "settled", stage: sec90ImportAborted, phases: replaced, opened: net, move: net, prepare: journals, garbage: func(t *testing.T, x *sec90Import) []string {
			rel, _ := filepath.Rel(x.net, filepath.Join(x.jail(), "root.ext4"))
			return []string{rel}
		}},
		// The copy's lifecycle journal holds a record: a proof by path would
		// see a started owner.
		{name: "settled-persistent", op: "settled", stage: sec90ImportAborted, phases: replaced, opened: persistent, move: persistent, prepare: journals, garbage: func(t *testing.T, x *sec90Import) []string { return []string{"x.intent.json"} }},
	}
	for _, c := range cases {
		for _, phase := range c.phases {
			t.Run(c.name+"/"+phase, func(t *testing.T) {
				op := sec90ImportOpNamed(t, c.op)
				x, _, run := op.build(t, false)
				if c.prepare != nil {
					c.prepare(t, x)
				}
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
				moved := sec90OnImportOpen(t, opened, move, func(moved string) {
					if phase == "replaced" {
						sec90CopyTree(t, moved, move, garbage...)
						for _, n := range drop {
							if err := os.Remove(filepath.Join(move, n)); err != nil {
								t.Error(err)
							}
						}
						copied = sec90Tree(t, move)
					}
					hooked.Store(true)
				})
				var err error
				if c.epilogue {
					err = run()
				} else {
					err = sec90NoBarrierAfter(t, move, &hooked, run)
				}
				if err != nil {
					t.Fatalf("operation: %v", err)
				}
				publicationJournalOpenedHook = nil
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

// SEC-90 slice 5e: a writer keeps the journal it read. The allocation
// journal (Begin) and the abort journal (the abort) are moved away right after
// the operation read them, and a copy takes the path (byte-identical, or
// garbled): the operation refuses (the journal at its name is no longer the
// one it read, as the path form's mkdir and check could not see), leaves both
// trees as they were, and makes no barrier at the path.
func TestSEC90Slice5eWritersRefuseMovedJournal(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, c := range []struct{ op, which string }{{"begin", "allocation"}, {"abort", "aborts"}, {"abort-unrouted", "aborts"}} {
		for _, garble := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%s/garbled-%v", c.op, c.which, garble), func(t *testing.T) {
				x, dirs, run := sec90ImportOpNamed(t, c.op).build(t, false)
				dir := dirs[c.which]
				if c.which == "aborts" {
					// A record the copy can garble.
					x.plantOtherAbort(t)
				}
				var copied map[string]string
				var hooked atomic.Bool
				moved := sec90OnImportOpen(t, dir, dir, func(moved string) {
					var g []string
					if garble {
						g = sec90ImportRecords(t, moved)
					}
					sec90CopyTree(t, moved, dir, g...)
					copied = sec90Tree(t, dir)
					hooked.Store(true)
				})
				was := sec90Tree(t, dir)
				err := sec90NoBarrierAfter(t, dir, &hooked, run)
				publicationJournalOpenedHook = nil
				if !hooked.Load() {
					t.Fatal("the operation did not open the journal")
				}
				if !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("a writer whose journal moved: %v", err)
				}
				if got := sec90Tree(t, dir); !maps.Equal(got, copied) {
					t.Errorf("the copy at the path changed:\n  was %v\n  now %v", copied, got)
				}
				if got := sec90Tree(t, moved); !maps.Equal(got, was) {
					t.Errorf("the moved journal changed:\n  was %v\n  now %v", was, got)
				}
			})
		}
	}
}

// SEC-90 slice 5e: an abort that joins a running seal reads the abort
// journal it wrote its closing record into again, not the one at the path.
// The seal's cancellation moves the journal away and leaves a copy at the
// path holding a receipt for the abort: the abort must not answer with it,
// and must remove the pair and write its own receipt below the journal it
// holds.
func TestSEC90Slice5eAbortJoinRereadsHeldJournal(t *testing.T) {
	x, _, run := sec90ImportOpNamed(t, "abort").build(t, false)
	a := x.abortCommand()
	dir := x.abortsDir()
	moved := dir + "-joined"
	planted := PublicationImportAbortReceipt{Version: 1, Abort: a, RemovedAt: sec90ImportRequested.Add(time.Hour)}
	done := make(chan struct{})
	x.f.publicationImportLease = done
	x.f.publicationImportOwner = x.id()
	x.f.publicationImportCommand = x.s.Restore.CommandSHA256
	x.f.publicationImportCancel = func() {
		defer close(done)
		if err := os.Rename(dir, moved); err != nil {
			t.Error(err)
			return
		}
		sec90CopyTree(t, moved, dir)
		raw, err := json.Marshal(planted)
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, x.id()+".receipt.json"), raw, 0o600)
		}
		if err != nil {
			t.Error(err)
		}
	}
	want, _ := json.Marshal(planted)
	err := run()
	if err != nil {
		t.Fatalf("abort: %v", err)
	}
	if _, err := os.Lstat(moved); err != nil {
		t.Fatal("the seal's cancellation did not run")
	}
	raw, err := os.ReadFile(filepath.Join(moved, x.id()+".receipt.json"))
	var got PublicationImportAbortReceipt
	if err != nil || json.Unmarshal(raw, &got) != nil || got.RemovedAt.Equal(planted.RemovedAt) {
		t.Errorf("the held journal's receipt %q (%v), want the abort's own", raw, err)
	}
	if names := sec90DirNames(t, x.jail()); len(names) != 0 {
		t.Errorf("the abort left the pair: %v", names)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, x.id()+".receipt.json")); err != nil || string(raw) != string(want) {
		t.Errorf("the copy's receipt changed: %q (%v)", raw, err)
	}
}

// SEC-90 slice 5e: the abort's never-started proof refuses an owner whose
// lifecycle journal holds a record, as its path form did, both in the abort
// and in the accounting's proof.
func TestSEC90Slice5eNeverStartedRefusesStartedOwner(t *testing.T) {
	for _, op := range []string{"abort", "settled"} {
		for _, path := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/path-%v", op, path), func(t *testing.T) {
				x, _, run := sec90ImportOpNamed(t, op).build(t, path)
				if err := os.WriteFile(filepath.Join(x.persistentDir(), x.id()+".intent.json"), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := run(); !errors.Is(err, ErrProfileConflict) {
					t.Fatalf("an owner with a lifecycle record: %v", err)
				}
			})
		}
	}
}

// sec90ImportModes are the modes and owners the checks are compared on:
// group- and other-readable, -searchable and -writable (and other-readable
// alone, which trusted accepts and a 0700 check refuses), a foreign owner, and
// each of the setgid, sticky and setuid bits.
var sec90ImportModes = []struct {
	mode  os.FileMode
	owner int
}{{0o750, 0}, {0o711, 0}, {0o705, 0}, {0o720, 0}, {0o702, 0}, {0o777, 0}, {0o700, 1000}, {0o700 | os.ModeSetgid, 0}, {0o700 | os.ModeSticky, 0}, {0o700 | os.ModeSetuid, 0}}

// SEC-90 slice 5e: every operation checks each directory on its descriptor
// as its path form checked it by path, and acts alike. For each directory
// and each mode or owner, the product and its path form run on identical
// fixtures and must give the same answer and leave the same tree: the
// directory a record is created in, and the lifecycle journal the abort
// lists, as trusted checks them (root-owned, not group- or other-writable,
// and the same of every ancestor), the allocation and abort journals'
// readers with permission bits 0700 too, and the network workspace, the
// fleet directory and the owner workspace with no check where the path
// forms made none. A refused product call works again once the mode is
// restored.
func TestSEC90Slice5eChecksMatchPathForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	refusals := 0
	for _, op := range sec90ImportOps() {
		_, dirs, _ := op.build(t, false)
		for _, which := range slices.Sorted(maps.Keys(dirs)) {
			for _, c := range sec90ImportModes {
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
						trees[i] = sec90ImportTree(t, x)
						if err := os.Chown(target, 0, 0); err != nil {
							t.Fatal(err)
						}
						if err := os.Chmod(target, 0o700); err != nil {
							t.Fatal(err)
						}
						if answers[i] != nil && !path {
							if err := run(); err != nil {
								t.Errorf("restored: %v", err)
							}
						}
					}
					if sec90Kind(answers[0]) != sec90Kind(answers[1]) {
						t.Errorf("%v (%s), the path form %v (%s)", answers[0], sec90Kind(answers[0]), answers[1], sec90Kind(answers[1]))
					}
					if d := sec90ImportTreeDiff(trees[0], trees[1]); len(d) != 0 {
						t.Errorf("the trees differ (product, path): %v", d)
					}
					if answers[0] != nil {
						refusals++
						if !sec90Typed(answers[0]) && !errors.Is(answers[0], ErrProfileConflict) {
							t.Errorf("untyped refusal %v", answers[0])
						}
					}
				})
			}
		}
	}
	if refusals == 0 {
		t.Fatal("no check refused")
	}
}

// SEC-90 slice 5e: the checks are made on the descriptors, not repeated on
// the path. Right after a directory with a check is opened it is moved away
// and made group-writable, and a copy that passes every check takes its
// path: the operation refuses, and neither tree changes.
func TestSEC90Slice5eChecksPinnedDirectories(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, c := range []struct{ op, which string }{
		{"begin", "workspace"}, {"begin", "allocation"}, {"begin", "aborts"}, {"route-alias", "fleet"},
		{"seal", "workspace"}, {"abort", "aborts"}, {"abort-unrouted", "aborts"}, {"abort-lookup", "aborts"}, {"settled", "persistent"},
	} {
		t.Run(c.op+"/"+c.which, func(t *testing.T) {
			x, dirs, run := sec90ImportOpNamed(t, c.op).build(t, false)
			target := dirs[c.which]
			var copied map[string]string
			moved := sec90OnImportOpen(t, target, target, func(moved string) {
				sec90CopyTree(t, moved, target)
				copied = sec90Tree(t, target)
				if err := os.Chmod(moved, 0o720); err != nil {
					t.Error(err)
				}
			})
			t.Cleanup(func() { os.Chmod(moved, 0o700) })
			was := sec90Tree(t, target)
			err := run()
			publicationJournalOpenedHook = nil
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
}

// SEC-90 slice 5e: a journal that appears between the operation's read
// (missing) and its mkdirat (EEXIST), or one the operation read whose mode
// or owner changes there, passes the same checks as one that was there all
// along: trusted's, as the path form checked it after its mkdir.
// The directory is planted inside the operation's mkdir with each mode or
// owner; the product and its path form give the same answer and leave the
// same tree, and the refused modes refuse.
func TestSEC90Slice5eChecksJournalCreatedConcurrently(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	rows := []struct {
		name, label string
		build       func(t *testing.T, path bool) (*sec90Import, string, func() error)
		// existing: the journal was there when the operation read it; its
		// mode or owner changes inside the mkdir (EEXIST), and the check
		// after the mkdir must see it.
		existing bool
	}{
		{"allocation", "publication-import-allocation-dir", func(t *testing.T, path bool) (*sec90Import, string, func() error) {
			x := newSEC90Import(t, sec90ImportRoute, path)
			x.mkdirs(t, x.abortsDir())
			return x, x.allocationDir(), x.begin
		}, false},
		{"aborts", "publication-import-aborts-dir", func(t *testing.T, path bool) (*sec90Import, string, func() error) {
			x := newSEC90Import(t, sec90ImportNone, path)
			return x, x.abortsDir(), x.abort
		}, false},
		{"allocation-existing", "publication-import-allocation-dir", func(t *testing.T, path bool) (*sec90Import, string, func() error) {
			x := newSEC90Import(t, sec90ImportRoute, path)
			x.mkdirs(t, x.abortsDir(), x.allocationDir())
			return x, x.allocationDir(), x.begin
		}, true},
		{"aborts-existing", "publication-import-aborts-dir", func(t *testing.T, path bool) (*sec90Import, string, func() error) {
			x := newSEC90Import(t, sec90ImportNone, path)
			x.mkdirs(t, x.abortsDir())
			return x, x.abortsDir(), x.abort
		}, true},
	}
	for _, row := range rows {
		for _, c := range sec90ImportModes {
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
						t.Fatalf("path %v: the operation never created the journal", path)
					}
					trees[i] = sec90ImportTree(t, x)
				}
				if sec90Kind(answers[0]) != sec90Kind(answers[1]) {
					t.Errorf("%v (%s), the path form %v (%s)", answers[0], sec90Kind(answers[0]), answers[1], sec90Kind(answers[1]))
				}
				if d := sec90ImportTreeDiff(trees[0], trees[1]); len(d) != 0 {
					t.Errorf("the trees differ (product, path): %v", d)
				}
				writable := c.mode&0o022 != 0 || c.owner != 0
				if writable != (answers[0] != nil) || answers[0] != nil && !errors.Is(answers[0], errUntrustedNamespace) {
					t.Errorf("a planted %v/%d journal: %v", c.mode, c.owner, answers[0])
				}
			})
		}
	}
}

// SEC-90 slice 5e: the operations keep their answers at the edges, each
// against its path form: a directory missing gives the same answer. A
// directory that is a symlink or a file may change the answer, but only to a
// typed refusal: the path forms followed a symlinked network workspace,
// fleet directory, owner workspace or journal (or refused it with trusted's
// untyped error), and never accepted where the product refuses.
func TestSEC90Slice5eReaderEdges(t *testing.T) {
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
	for _, op := range sec90ImportOps() {
		_, dirs, _ := op.build(t, false)
		for _, which := range slices.Sorted(maps.Keys(dirs)) {
			for _, name := range slices.Sorted(maps.Keys(swap)) {
				t.Run(op.name+"/"+which+"/"+name, func(t *testing.T) {
					var errs [2]error
					for i, path := range []bool{false, true} {
						_, dirs, run := op.build(t, path)
						swap[name](t, dirs[which])
						errs[i] = run()
					}
					a, b := sec90Kind(errs[0]), sec90Kind(errs[1])
					if a == b {
						return
					}
					if name == "missing" {
						t.Errorf("%s (%v), the path form %s (%v)", a, errs[0], b, errs[1])
						return
					}
					if !sec90Typed(errs[0]) || errs[1] != nil && sec90Typed(errs[1]) {
						t.Errorf("%s (%v), the path form %s (%v)", a, errs[0], b, errs[1])
					}
					t.Logf("changed: %s, the path form %s", a, b)
				})
			}
		}
	}
}

// sec90ImportAbortRecords writes n valid aborts (closing record and receipt)
// of imports that never began into the abort journal, by path.
func sec90ImportAbortRecords(t *testing.T, x *sec90Import, from, n int) {
	t.Helper()
	x.mkdirs(t, x.abortsDir())
	for i := from; i < from+n; i++ {
		b := x.s
		id := sec90ID(200000 + i)
		b.Restore.OperationID, b.Restore.Identity.OperationID = id, id
		a := PublicationImportAbort{Spec: b, AbortOperationID: sec90ID(300000 + i), RequestedAt: sec90ImportRequested}
		r := PublicationImportAbortReceipt{Version: 1, Abort: a, RemovedAt: sec90ImportRequested.Add(time.Second)}
		if !r.ValidFor(a) {
			t.Fatal("abort fixture")
		}
		for name, v := range map[string]any{id + ".closing.json": a, id + ".receipt.json": r} {
			raw, err := json.Marshal(v)
			if err == nil {
				err = os.WriteFile(filepath.Join(x.abortsDir(), name), raw, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}

// SEC-90 slice 5e: the abort journal's listing is bounded as before: 2048
// entries (1024 aborts) are read, and a 2049th refuses. A bound one entry
// too narrow refuses 2048; a listing one entry too narrow or too wide is
// TestSEC90Slice5eAbortListingBoundRefusesBeforeReading's.
func TestSEC90Slice5eAbortListingBound(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	x := newSEC90Import(t, sec90ImportNone, false)
	sec90ImportAbortRecords(t, x, 0, 1024)
	if n := len(sec90DirNames(t, x.abortsDir())); n != 2048 {
		t.Fatalf("fixture holds %d entries", n)
	}
	states, err := readPublicationImportAborts(x.net)
	if err != nil || len(states) != 1024 {
		t.Fatalf("2048 entries: %d aborts, %v", len(states), err)
	}
	if err := os.WriteFile(filepath.Join(x.abortsDir(), sec90ID(400000)+".closing.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPublicationImportAborts(x.net); !errors.Is(err, ErrRecoveryRequired) {
		t.Errorf("2049 entries: %v, want ErrRecoveryRequired", err)
	}
}

// SEC-90 slice 5e (rv1057): the abort journal's listing bound refuses a
// 2049-entry journal before it reads any record, as the path form did
// (os.ReadDir listed every entry and the bound refused before the loop). A
// listing one entry too narrow (2048) passes the bound, sorts what it listed
// and reads the first record durably before it refuses (or, when the
// directory order leaves out the 2049th entry, accepts); one too wide reads
// them all. The reads are observable through durableHook whatever the
// directory order.
func TestSEC90Slice5eAbortListingBoundRefusesBeforeReading(t *testing.T) {
	x := newSEC90Import(t, sec90ImportNone, false)
	sec90ImportAbortRecords(t, x, 0, 1024)
	if err := os.WriteFile(filepath.Join(x.abortsDir(), sec90ID(400000)+".closing.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := len(sec90DirNames(t, x.abortsDir())); n != 2049 {
		t.Fatalf("fixture holds %d entries", n)
	}
	reads := 0
	durableHook = func(op durableOp) error {
		if !op.Done && op.Kind == "fsync" && strings.HasPrefix(op.Label, "read:") {
			reads++
		}
		return nil
	}
	t.Cleanup(func() { durableHook = nil })
	_, err := readPublicationImportAborts(x.net)
	durableHook = nil
	if !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("2049 entries: %v, want ErrRecoveryRequired", err)
	}
	if reads != 0 {
		t.Fatalf("2049 entries: %d records read before the refusal, want none", reads)
	}
}

// SEC-90 slice 5e: the allocation journal's listing is bounded as before (at
// most 48 entries, three per attempt). Its largest valid journal, 15 retired
// attempts and a complete 16th (32 entries), is read whole: a listing below
// 32 would miss attempts. (Between 32 and 48 the bound is equivalent: more
// valid names than a valid journal holds are refused on their own.)
func TestSEC90Slice5eAllocationListingBound(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	x := newSEC90Import(t, sec90ImportRoute, false)
	x.mkdirs(t, x.allocationDir())
	p := x.r.mp
	pair := publicationPairOwnership{CommandSHA256: x.s.Restore.CommandSHA256,
		Root: retainedDiskSeal{SHA256: x.s.Source.Snapshot.Root.SHA256, Bytes: x.s.Source.Snapshot.Root.Bytes, Device: 7, Inode: 10},
		Data: retainedDiskSeal{SHA256: x.s.Source.Snapshot.Data.SHA256, Bytes: x.s.Source.Snapshot.Data.Bytes, Device: 7, Inode: 11}}
	write := func(n int, kind string) {
		r := publicationAllocation{Version: 1, Attempt: n, DirectoryDevice: 7, DirectoryInode: 9, UID: p.UID, GID: p.GID, Pair: pair}
		raw, err := json.Marshal(r)
		if err == nil {
			err = os.WriteFile(filepath.Join(x.allocationDir(), allocationName(n, kind)), raw, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for n := 1; n <= publicationAllocationLimit; n++ {
		write(n, "intent")
		if n < publicationAllocationLimit {
			write(n, "retired")
		}
	}
	write(publicationAllocationLimit, "complete")
	ws, err := pinPublicationRoot(x.ws)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	states, dir, err := readPublicationAllocations(ws, p, x.s)
	if dir != nil {
		dir.Close()
	}
	if err != nil || len(states) != publicationAllocationLimit || !states[publicationAllocationLimit-1].Complete {
		t.Fatalf("32 entries: %d attempts, %v", len(states), err)
	}
}

// sec90ImportOpen counts this process's open descriptors.
func sec90ImportOpen(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// SEC-90 slice 5e: every operation closes the descriptors it opens. The
// garbage collector is off while descriptors are counted, so an *os.File
// left to its finalizer counts as a leak.
func TestSEC90Slice5eClosesDescriptors(t *testing.T) {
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
	for _, op := range sec90ImportOps() {
		t.Run(op.name, func(t *testing.T) {
			_, _, run := op.build(t, false)
			if err := run(); err != nil {
				t.Fatal(err)
			}
			count(t, run, false)
		})
	}
	// Each directory with a check, refused after the operation opened it.
	for _, c := range []struct{ op, which string }{
		{"begin", "workspace"}, {"begin", "allocation"}, {"begin", "aborts"}, {"route-alias", "fleet"}, {"seal", "workspace"},
		{"abort", "aborts"}, {"abort", "persistent"}, {"abort", "allocation"}, {"abort-unrouted", "aborts"}, {"settled", "persistent"},
	} {
		t.Run(c.op+"/refused-"+c.which, func(t *testing.T) {
			_, dirs, run := sec90ImportOpNamed(t, c.op).build(t, false)
			if err := os.Chmod(dirs[c.which], 0o720); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(dirs[c.which], 0o700)
			count(t, run, true)
		})
	}
	// Refusals after every directory was opened: a marker that is not a
	// record (the lookup and the chunk), a foreign entry in the pair's jail
	// (the abort, which holds its abort journal and the owner workspace).
	t.Run("lookup/refused-record", func(t *testing.T) {
		x, _, run := sec90ImportOpNamed(t, "lookup").build(t, false)
		if err := os.WriteFile(x.marker("publication-import-prepared.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		count(t, run, true)
	})
	t.Run("chunk/refused-seals", func(t *testing.T) {
		x, _, run := sec90ImportOpNamed(t, "chunk").build(t, false)
		if err := os.WriteFile(x.marker("publication-import-disks.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		count(t, run, true)
	})
	// A refusal after the journal was opened: a record that is not one in
	// the allocation journal (Begin's replay) and in the abort journal (the
	// abort lookup, through the fleet's reader).
	t.Run("begin-replay/refused-allocation-record", func(t *testing.T) {
		x, _, run := sec90ImportOpNamed(t, "begin-replay").build(t, false)
		if err := os.WriteFile(filepath.Join(x.allocationDir(), allocationName(1, "complete")), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		count(t, run, true)
	})
	t.Run("abort-lookup/refused-record", func(t *testing.T) {
		x, _, run := sec90ImportOpNamed(t, "abort-lookup").build(t, false)
		if err := os.WriteFile(filepath.Join(x.abortsDir(), x.id()+".receipt.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		count(t, run, true)
	})
	// The start of an import that is not prepared refuses after reading its
	// markers below the pinned owner workspace.
	t.Run("start/refused-receiving", func(t *testing.T) {
		x, _, _ := sec90ImportOpNamed(t, "begin-replay").build(t, false)
		count(t, func() error {
			_, err := x.f.StartPublicationRestore(context.Background(), x.s)
			return err
		}, true)
	})
	// A fleet directory that is not the network workspace's child (as the
	// node-held fixtures build one) is opened below its own pinned parent.
	t.Run("chunk/fleet-outside-network", func(t *testing.T) {
		x, _, run := sec90ImportOpNamed(t, "chunk").build(t, false)
		elsewhere := filepath.Join(x.base(), "elsewhere")
		x.mkdirs(t, elsewhere)
		moved := filepath.Join(elsewhere, "fleet")
		if err := os.Rename(x.fleet, moved); err != nil {
			t.Fatal(err)
		}
		x.f.dir = moved
		if err := run(); err != nil {
			t.Fatal(err)
		}
		count(t, run, false)
	})
	t.Run("abort/refused-pair", func(t *testing.T) {
		x, _, run := sec90ImportOpNamed(t, "abort").build(t, false)
		if err := os.WriteFile(filepath.Join(x.jail(), "foreign"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		count(t, run, true)
	})
}

// SEC-90 slice 5e: crash consistency is unchanged. Each operation and its
// path form (the base's code, sec90_slice5e_path_forms_linux_test.go) run on
// identical fixtures; their durable traces (every create, write, fsync,
// link, mkdir and directory fsync, the directory each acts on, and the tree
// when it runs) must be equal.
func TestSEC90Slice5eBarriersMatchPathForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, op := range sec90ImportOps() {
		t.Run(op.name, func(t *testing.T) {
			var traces [2][]sec90TraceOp
			for i, path := range []bool{false, true} {
				x, _, run := op.build(t, path)
				traces[i] = sec90Slice5dTrace(t, x.net, run)
			}
			// The accounting's proof only lists (no durable operation, as
			// before); every other operation makes some.
			if len(traces[0]) == 0 && op.name != "settled" {
				t.Fatal("no durable operation")
			}
			if !slices.Equal(traces[0], traces[1]) {
				t.Errorf("the durable trace differs from the path form's:\n  product %+v\n  path    %+v", traces[0], traces[1])
			}
		})
	}
	// An abort that resumes after its closing record: the record is read
	// durably (its data, then the journal) before the pair is removed.
	t.Run("abort-closing-replay", func(t *testing.T) {
		var traces [2][]sec90TraceOp
		for i, path := range []bool{false, true} {
			x, _, run := sec90ImportOpNamed(t, "abort").build(t, path)
			if err := snapshotWrite(x.abortsDir(), x.id()+".closing.json", x.abortCommand()); err != nil {
				t.Fatal(err)
			}
			traces[i] = sec90Slice5dTrace(t, x.net, run)
		}
		if !slices.Equal(traces[0], traces[1]) {
			t.Errorf("the durable trace differs from the path form's:\n  product %+v\n  path    %+v", traces[0], traces[1])
		}
	})
	// A new allocation journal (Begin of a routed owner without one): its
	// mkdir and the workspace barrier.
	t.Run("begin-allocation-created", func(t *testing.T) {
		var traces [2][]sec90TraceOp
		for i, path := range []bool{false, true} {
			x := newSEC90Import(t, sec90ImportRoute, path)
			traces[i] = sec90Slice5dTrace(t, x.net, x.begin)
		}
		if !slices.Equal(traces[0], traces[1]) {
			t.Errorf("the durable trace differs from the path form's:\n  product %+v\n  path    %+v", traces[0], traces[1])
		}
	})
	// One new record, exactly: its bytes and their fsync, the link, then the
	// directory's fsync, all on the directory it was opened in.
	t.Run("record-exact", func(t *testing.T) {
		x := newSEC90Import(t, sec90ImportRoute, false)
		ws, err := pinPublicationRoot(x.ws)
		if err != nil {
			t.Fatal(err)
		}
		defer ws.Close()
		trace := sec90Slice5dTrace(t, x.net, func() error { return publicationAtomicWriteAt(ws, "restore.json", x.r.record, nil) })
		var got []string
		for _, op := range trace {
			got = append(got, op.kind+" "+op.label+" "+op.at)
		}
		rel, _ := filepath.Rel(x.net, x.ws)
		l := "publication:restore.json"
		want := []string{"write " + l + " " + rel + "/#tmpfile", "fsync " + l + " " + rel + "/#tmpfile", "link " + l + " ", "dirfsync dir:" + x.id() + " " + rel}
		if !slices.Equal(got, want) {
			t.Errorf("new record trace\n  got  %q\n  want %q", got, want)
		}
		// The replay reads the record durably (its data, then the
		// directory) and fsyncs the directory again.
		trace = sec90Slice5dTrace(t, x.net, func() error { return publicationAtomicWriteAt(ws, "restore.json", x.r.record, nil) })
		got = got[:0]
		for _, op := range trace {
			got = append(got, op.kind+" "+op.label+" "+op.at)
		}
		want = []string{"fsync read:restore.json " + rel + "/restore.json", "dirfsync dir:" + x.id() + " " + rel, "dirfsync dir:" + x.id() + " " + rel}
		if !slices.Equal(got, want) {
			t.Errorf("replayed record trace\n  got  %q\n  want %q", got, want)
		}
	})
}

// sec90Slice5eGuardRules are slice 5e's: the publication import's journals,
// the fleet directory (named by f.dir) and the workspace paths, given only to
// the pins.
func sec90Slice5eGuardRules() sec90GuardRules {
	return sec90GuardRules{
		journals: map[string]string{
			"publicationAllocationName": publicationAllocationName, "publicationAbortsName": publicationAbortsName, "persistentJournalName": persistentJournalName,
		},
		descriptorJournal: map[string]bool{"openPublicationDir": true, "openPublicationTrustedDir": true, "ensurePublicationTrustedDir": true, "mkdirJournalAt": true, "sameJournalEntry": true},
		workspaceCallees:  map[string]bool{"pinPublicationRoot": true, "readPublicationImportAborts": true},
		workspaceFields:   map[string]bool{"dir": true},
		extraWorkspaceCallees: map[string]map[string]bool{
			"pinPublicationOwner": {"filepath.Dir": true, "filepath.Base": true},
		},
		allowedBanned: map[string]map[string]bool{
			"pinPublicationRoot": {"openJournalRoot": true},
			"publicationTrusted": {"trusted": true},
			// The record and the pair's disks are created as unnamed files
			// in the directory descriptor and linked there.
			"publicationAtomicWriteAt":  {"unix.Openat": true, "unix.Linkat": true},
			"allocatePublicationPairAt": {"unix.Openat": true, "unix.Linkat": true},
			// The pair's jail is a descriptor; its disks are opened, listed,
			// checked and removed below it.
			"writePublicationChunk":         {"unix.Openat2": true},
			"publicationImportPairAbsentAt": {"os.Open": true},
			"removePublicationImportPair":   {"os.Open": true, "unix.Fstatat": true, "unix.Unlinkat": true},
		},
	}
}

// sec90Slice5eGuarded are the slice's functions, by file.
var sec90Slice5eGuarded = map[string]map[string]bool{
	"publication_import.go":                  {"readPublicationImport": true, "LookupPublicationRestore": true, "beginPublicationRestore": true, "WritePublicationRestoreChunk": true, "sealPublicationRestore": true, "StartPublicationRestore": true, "writeImportRoute": true},
	"publication_import_linux.go":            {"importOwnershipAt": true, "writePublicationChunk": true, "sealPublicationPair": true},
	"publication_import_allocation_linux.go": {"allocationWriteAt": true, "publicationAtomicWriteAt": true, "readPublicationAllocations": true, "readPublicationAllocationsIn": true, "allocatePublicationPairAt": true, "finalizePublicationAllocation": true, "removePublicationAllocation": true},
	"publication_import_abort.go":            {"readPublicationImportAborts": true, "readPublicationImportAbortsAt": true, "readPublicationImportAbortsIn": true, "publicationImportFenceAt": true, "LookupPublicationRestoreAbort": true, "AbortPublicationRestore": true},
	"publication_import_abort_linux.go":      {"publicationImportPairAbsentAt": true, "removePublicationImportPair": true},
	"publication_import_admission_linux.go":  {"publicationAdmissionWriteAt": true},
	"publication_import_journal.go": {"pinPublicationRoot": true, "openPublicationDir": true, "pinPublicationNetwork": true, "pinPublicationNetworkForImport": true, "pinPublicationOwner": true,
		"publicationTrusted": true, "openPublicationTrustedDir": true, "ensurePublicationTrustedDir": true, "publicationNeverStartedAt": true, "publicationAbortSettled": true, "readRestoreAt": true, "snapshotWriteAt": true},
	"persistent_restart_linux.go": {"openRetainedJailAt": true, "makeRestartJailAt": true, "sealRetainedPairAt": true},
}

// SEC-90 slice 5e: the slice's functions use no path primitive of the
// journals: no record is created, read, checked or fsynced, and no directory
// created, checked or listed, by path; none takes a path primitive as a
// value or through a renamed import; the workspace paths and the fleet
// directory's path are given only to the pins (the 5b guard, with this
// slice's journals and helpers).
func TestSEC90Slice5eJournalPathPrimitivesGuard(t *testing.T) {
	fset := token.NewFileSet()
	seen, want := 0, 0
	for file, names := range sec90Slice5eGuarded {
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		found, bad := sec90JournalGuardViolations(fset, f, names, sec90Slice5eGuardRules())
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

// SEC-90 slice 5e: the guard rejects the bypasses of the slice's functions:
// a record read by path, a journal checked by path, the fleet directory's
// path given to a reader, a journal opened through a path built from its
// name, a path fsync, and a workspace path given to another helper.
func TestSEC90Slice5eJournalPathPrimitivesGuardRejectsBypasses(t *testing.T) {
	const header = "package hostruntime\n\nimport (\n\t\"os\"\n\t\"path/filepath\"\n\n\t\"golang.org/x/sys/unix\"\n)\n\nvar _ = os.Getpid\nvar _ = filepath.Join\nvar _ = unix.Getpid\n\n"
	names := map[string]bool{"readPublicationImport": true, "LookupPublicationRestore": true, "readPublicationAllocations": true, "AbortPublicationRestore": true, "publicationAtomicWriteAt": true, "publicationAbortSettled": true}
	for _, c := range []struct{ name, src string }{
		{"record read by path", `func readPublicationImport(ws *os.File) error {
	_, e := readJournalMode(filepath.Join(ws.Name(), "publication-import.json"), true)
	return e
}`},
		{"journal checked by path", `func readPublicationAllocations(ws *os.File) error {
	return trusted(filepath.Join(ws.Name(), publicationAllocationName), true)
}`},
		{"fleet path to a reader", `func (f *PersistentFleet) LookupPublicationRestore() error {
	_, e := readJournalAt(nil, f.dir, true)
	return e
}`},
		{"journal path from its name", `func (f *PersistentFleet) AbortPublicationRestore(network *os.File) error {
	_, e := os.ReadDir(filepath.Join(network.Name(), publicationAbortsName))
	return e
}`},
		{"path fsync", `func publicationAtomicWriteAt(dir *os.File) error {
	return syncDir(dir.Name())
}`},
		{"workspace path to another helper", `func (f *PersistentFleet) publicationAbortSettled(p Profile) error {
	return publicationNeverStarted(p.Workspace)
}`},
		{"unix open of a journal", `func readPublicationAllocations(path string) error {
	_, e := unix.Open(path, unix.O_RDONLY, 0)
	return e
}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "bypass.go", header+c.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			found, bad := sec90JournalGuardViolations(fset, f, names, sec90Slice5eGuardRules())
			if found != 1 || len(bad) == 0 {
				t.Fatalf("guard accepted the bypass (%d functions found)", found)
			}
		})
	}
}

// SEC-90 slice 5e: an allocation journal exchanged with a relative symlink
// that stays beneath the owner workspace (RESOLVE_BENEATH alone would not
// refuse it) is never followed: Begin's replay never publishes through it.
func TestSEC90PublicationImportRefusesSymlinkBeneathWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	x := newSEC90Import(t, sec90ImportBegun, false)
	other := x.allocationDir() + "-other"
	x.mkdirs(t, other)
	alt := filepath.Join(x.ws, "alt")
	if err := os.Symlink(filepath.Base(other), alt); err != nil {
		t.Fatal(err)
	}
	ws, alloc := sec90Genuine(t, x.ws), sec90Genuine(t, x.allocationDir())
	var mu sync.Mutex
	if bad := hostpathtest.ExchangeLoop(t, x.allocationDir(), alt, 2*time.Second, func() string {
		mu.Lock()
		defer mu.Unlock()
		sec90Collect(ws, "publication-import-disks.json")
		sec90Collect(alloc, allocationName(1, "complete"))
		if err := x.begin(); err != nil && !sec65Recovery(err) {
			return "untyped refusal: " + err.Error()
		}
		if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
			return "published an allocation record through a symlink beneath the workspace"
		}
		return ""
	}); bad != "" {
		t.Fatal(bad)
	}
}
