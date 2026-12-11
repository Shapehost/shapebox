//go:build linux

package hostruntime

// SEC-90 slice 5d: the tenant network prune and its tombstone readers act
// below descriptors. The prune (pruneTenantNetworkHistoryLocked) reads and
// edits the pool below one descriptor opened beneath the pinned network
// workspace, pins each owner workspace from the owner lock it holds, and
// opens the owner's tombstone directory, lifecycle journal, restart and
// recovery journals below that pin; it lists, reads, links, unlinks and
// fsyncs below them. The recovery's tombstone read
// (readTenantNetworkTombstone) and the setup guard (tenantNetworkTombstoned)
// pin the workspace they are given and open every directory below it. The
// prune races in writer mode and the readers in reader mode; each operation
// is checked with the opened directory (or the pinned workspace) moved away
// inside the call (persistentJournalOpenedHook, operationsJournalOpenedHook,
// persistentWorkspaceLockedHook), on its descriptor checks against its path
// form, with a descriptor count with the garbage collector off, and its
// durable trace is compared with its path form's
// (sec90_slice5d_path_forms_linux_test.go).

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
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// tenantOpenRecoveriesByPath is tenantNetworkOpenRecoveries of the
// workspace named by path (the create-interrupt fixtures check a manager's
// recovery journal); a missing workspace has none.
func tenantOpenRecoveriesByPath(workspace string) (map[string]bool, error) {
	ws, err := pinTenantWorkspace(workspace)
	if os.IsNotExist(err) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer ws.Close()
	return tenantNetworkOpenRecoveries(ws)
}

// The fixture's owner and its fixed allocations.
var (
	sec90TenantOwner = tenantID("a", 999)
	// sec90TenantTomb is an allocation an earlier prune removed: its
	// tombstone alone (T4).
	sec90TenantTomb = tenantID("a", 50)
	// sec90TenantKept0 is the oldest of the owner's 16 newest allocations,
	// which the keep rules hold back.
	sec90TenantKept0 = tenantID("a", 100)
	// sec90TenantReceipt is a settled stopped recovery (receipt only).
	sec90TenantReceipt = tenantID("a", 60)
)

// sec90Tenant is a tenant prune fixture: one restricted owner with 16 kept
// allocations, a tombstone (when tombstones is set), a settled recovery and
// an empty restart journal, and genuine descriptors of the owner's lifecycle
// journal and tombstone directory, the pool and the fleet directory for
// planting and collecting victims. The network workspace is a hostpathtest
// root; with split the fleet directory is in a tree of its own, so a race on
// the network workspace never reaches the owner workspaces.
type sec90Tenant struct {
	x                             *tenantFixture
	owner, ws, fleetRoot          string
	profile                       Profile
	journal, tombs, pool, fleetFD *os.File
	old                           time.Time
	n, slot                       int
	pending                       string
}

func newSEC90Tenant(t *testing.T, split, tombstones bool) *sec90Tenant {
	t.Helper()
	p, _ := fixture(t)
	p.Workspace = hostpathtest.NewRoot(t)
	fleetRoot := p.Workspace
	if split {
		fleetRoot = hostpathtest.NewRoot(t)
	}
	dir := filepath.Join(fleetRoot, "fleet")
	pool := filepath.Join(p.Workspace, "persistent-network")
	for _, d := range []string{dir, pool} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f := &PersistentFleet{ctx: context.Background(), p: p, dir: dir, limits: FleetLimits{UIDBase: 200000, GIDBase: 300000, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 1536}, managers: map[string]*PersistentManager{}}
	x := &tenantFixture{f: f, root: p.Workspace, pool: pool, now: time.Now().UTC().Truncate(time.Second), claims: map[string]poolClaim{}, owner: map[string]string{}, uids: map[string]uint32{}}
	withTenantClock(t, x.now)
	s := &sec90Tenant{x: x, owner: sec90TenantOwner, ws: filepath.Join(dir, sec90TenantOwner), fleetRoot: fleetRoot, old: x.now.Add(-72 * time.Hour)}
	x.route(t, s.owner, s.owner)
	x.stop(t, s.owner, s.owner, s.old.Add(-time.Hour))
	s.profile = x.ownerProfile(s.owner)
	for i := range tenantNetworkRetainNode {
		id := tenantID("a", 100+i)
		x.route(t, s.owner, id)
		created := x.now.Add(-30 * time.Hour).Add(time.Duration(i) * time.Minute)
		x.stop(t, s.owner, id, created.Add(time.Hour))
		x.alloc(t, s.owner, tenantClaim(id, s.nextSlot(), created, false), true)
	}
	if tombstones {
		x.route(t, s.owner, sec90TenantTomb)
		x.stop(t, s.owner, sec90TenantTomb, s.old.Add(-30*time.Minute))
		x.claims[sec90TenantTomb], x.owner[sec90TenantTomb] = tenantClaim(sec90TenantTomb, s.nextSlot(), s.old.Add(-2*time.Hour), false), s.owner
		x.tombstone(t, s.owner, sec90TenantTomb)
	}
	for _, d := range []string{tenantNetworkRecoveryName, tenantNetworkRestartsName} {
		if err := os.Mkdir(filepath.Join(s.ws, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(s.ws, tenantNetworkRecoveryName, sec90TenantReceipt+".receipt.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.journal = sec90Genuine(t, filepath.Join(s.ws, persistentJournalName))
	if tombstones {
		s.tombs = sec90Genuine(t, s.tombDir())
	}
	s.pool = sec90Genuine(t, pool)
	s.fleetFD = sec90Genuine(t, dir)
	return s
}

func (s *sec90Tenant) nextSlot() int {
	s.slot++
	return s.slot%persistentNetworkSlots + 1
}

func (s *sec90Tenant) tombDir() string     { return s.x.tombstoneDir(s.owner) }
func (s *sec90Tenant) journalDir() string  { return filepath.Join(s.ws, persistentJournalName) }
func (s *sec90Tenant) recoveryDir() string { return filepath.Join(s.ws, tenantNetworkRecoveryName) }
func (s *sec90Tenant) restartsDir() string { return filepath.Join(s.ws, tenantNetworkRestartsName) }
func (s *sec90Tenant) tombPath() string    { return filepath.Join(s.tombDir(), sec90TenantTomb+".json") }

// plant publishes a dead allocation of the owner below the genuine
// descriptors (its route, intent and cleaned stop, and its released pool
// set), older than every kept one: the next prune's victim.
func (s *sec90Tenant) plant() (string, error) {
	s.n++
	id := tenantID("a", 2000+s.n)
	created := s.old.Add(time.Duration(s.n) * time.Second)
	uid := s.x.uids[s.owner]
	route := fleetEntry{Version: 1, Owner: s.owner, OperationID: id, CommandSHA256: strings.Repeat("c", 64), NetworkMode: "restricted_ipv4_egress", ProfileSHA256: profileHash(s.x.f.p), RuntimeUID: uid, RuntimeGID: s.x.f.limits.GIDBase + (uid - s.x.f.limits.UIDBase)}
	if err := writeExclusiveAt(s.fleetFD, id+".json", route); err != nil {
		return "", err
	}
	end := created.Add(time.Hour)
	st := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: id, CommandSHA256: strings.Repeat("c", 64), ProfileSHA256: profileHash(s.profile), State: "starting", NetworkMode: "restricted_ipv4_egress", StartedAt: end.Add(-time.Minute)}
	if err := writeExclusiveAt(s.journal, id+".intent.json", st); err != nil {
		return "", err
	}
	st.State, st.StoppedAt = "stopped", &end
	st.Evidence.CleanupVerified = true
	if err := writeExclusiveAt(s.journal, id+".stopped.json", st); err != nil {
		return "", err
	}
	c := tenantClaim(id, s.nextSlot(), created, false)
	for _, phase := range tenantPhases(false) {
		v := c
		if phase == ".intent.json" {
			v = poolBase(c)
		}
		if err := writeExclusiveAt(s.pool, id+phase, v); err != nil {
			return "", err
		}
	}
	s.x.claims[id], s.x.owner[id] = c, s.owner
	return id, nil
}

func (s *sec90Tenant) mustPlant(t *testing.T) string {
	t.Helper()
	id, err := s.plant()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// collect removes a pruned victim's tombstone, records and route below the
// genuine descriptors, so a race keeps the fixture at its size.
func (s *sec90Tenant) collect(id string) {
	if s.tombs != nil {
		sec90Collect(s.tombs, id+".json")
	}
	sec90Collect(s.journal, id+".intent.json", id+".stopped.json")
	sec90Collect(s.fleetFD, id+".json")
	delete(s.x.claims, id)
	delete(s.x.owner, id)
}

func (s *sec90Tenant) prune() (tenantNetworkPruneResult, error) {
	s.x.f.mu.Lock()
	defer s.x.f.mu.Unlock()
	return s.x.f.pruneTenantNetworkHistoryLocked(context.Background())
}

func (s *sec90Tenant) prunePath() (tenantNetworkPruneResult, error) {
	s.x.f.mu.Lock()
	defer s.x.f.mu.Unlock()
	return sec90PathPruneTenantNetworkHistoryLocked(s.x.f, context.Background())
}

// pruneWant runs the prune and fails unless it removed want allocations.
func (s *sec90Tenant) pruneWant(want int) error {
	r, err := s.prune()
	if err == nil && r.Occupancy.Removed != want {
		return fmt.Errorf("the prune removed %d allocations, want %d", r.Occupancy.Removed, want)
	}
	return err
}

// batch plants a victim (unless a refused prune left the last one) and
// prunes it: a repeatable writer.
func (s *sec90Tenant) batch() error {
	if s.pending == "" {
		id, err := s.plant()
		if err != nil {
			return err
		}
		s.pending = id
	}
	r, err := s.prune()
	if err == nil && r.Occupancy.Removed == 1 {
		s.collect(s.pending)
		s.pending = ""
	}
	return err
}

func (s *sec90Tenant) readTombstone() error { return s.readTombstoneWith(false) }

func (s *sec90Tenant) readTombstoneWith(path bool) error {
	read := readTenantNetworkTombstone
	if path {
		read = sec90PathReadTenantNetworkTombstone
	}
	_, claim, err := read(s.ws, sec90TenantTomb)
	if err == nil && claim.ID != sec90TenantTomb {
		return fmt.Errorf("tombstone %+v", claim)
	}
	return err
}

func (s *sec90Tenant) tombstoned() error { return s.tombstonedWith(false) }

func (s *sec90Tenant) tombstonedWith(path bool) error {
	read := tenantNetworkTombstoned
	if path {
		read = sec90PathTenantNetworkTombstoned
	}
	ok, err := read(s.x.root, sec90TenantTomb)
	if err == nil && !ok {
		return errors.New("the setup guard does not see the tombstone")
	}
	return err
}

func sec90Slice5dWriters() []hostpathtest.Reader {
	// The owner workspace is pinned from its lock, which is taken by path:
	// it is the race root. The layout lives in the network workspace, not
	// the fleet directory, whose listing refuses foreign entries.
	owner := func(target func(s *sec90Tenant) string) func(t *testing.T) hostpathtest.Record {
		return func(t *testing.T) hostpathtest.Record {
			s := newSEC90Tenant(t, false, true)
			return hostpathtest.Record{Root: s.ws, Base: s.x.root, Target: target(s), Refused: sec65Recovery, Writes: true, Read: s.batch}
		}
	}
	return []hostpathtest.Reader{
		{Name: "tenant-prune-tombstones", NeedsRoot: true, Build: owner((*sec90Tenant).tombPath)},
		{Name: "tenant-prune-history", NeedsRoot: true, Build: owner(func(s *sec90Tenant) string {
			return filepath.Join(s.journalDir(), sec90TenantKept0+".stopped.json")
		})},
		{Name: "tenant-prune-recovery", NeedsRoot: true, Build: owner(func(s *sec90Tenant) string {
			return filepath.Join(s.recoveryDir(), sec90TenantReceipt+".receipt.json")
		})},
		// The pool is pinned below the network workspace, which the fleet is
		// not below here.
		{Name: "tenant-prune-pool", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			s := newSEC90Tenant(t, true, true)
			return hostpathtest.Record{Root: s.x.root, Target: filepath.Join(s.x.pool, sec90TenantKept0+".intent.json"), Refused: sec65Recovery, Writes: true, Read: s.batch}
		}},
	}
}

func sec90Slice5dReaders() []hostpathtest.Reader {
	return []hostpathtest.Reader{
		{Name: "tenant-tombstone-read", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			s := newSEC90Tenant(t, false, true)
			return hostpathtest.Record{Root: s.ws, Base: s.x.root, Target: s.tombPath(), Refused: sec65Recovery, Read: s.readTombstone}
		}},
		{Name: "tenant-tombstoned", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			s := newSEC90Tenant(t, false, true)
			return hostpathtest.Record{Root: s.x.root, Target: s.tombPath(), Refused: sec65Recovery, Read: s.tombstoned}
		}},
		// A prune with no victim reads the pool, the history, the recoveries
		// and the tombstones and changes nothing.
		{Name: "tenant-prune-read", NeedsRoot: true, Build: func(t *testing.T) hostpathtest.Record {
			s := newSEC90Tenant(t, false, true)
			return hostpathtest.Record{Root: s.ws, Base: s.x.root, Target: s.tombPath(), Refused: sec65Recovery, Read: func() error { return s.pruneWant(0) }}
		}},
	}
}

// No slice 5d writer or reader is a known loser: each pins its directories
// once and acts below them.
func TestSEC90AncestorAndRootRacesAgainstTenantNetworkPruneWriters(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice5dWriters(), nil)
}

func TestSEC90AncestorAndRootRacesAgainstTenantNetworkReaders(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90Slice5dReaders(), nil)
}

// sec90OnTenantOpen installs persistentJournalOpenedHook and
// operationsJournalOpenedHook: the first time a product call opens the
// directory named opened, the directory move is renamed to move+"-opened"
// and, when build is set, build makes a new tree at move from the moved
// one. It returns the moved path.
func sec90OnTenantOpen(t *testing.T, opened, move string, build func(moved string)) string {
	t.Helper()
	moved := move + "-opened"
	var once sync.Once
	hook := func(d *os.File) {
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
	persistentJournalOpenedHook, operationsJournalOpenedHook = hook, hook
	t.Cleanup(func() { persistentJournalOpenedHook, operationsJournalOpenedHook = nil, nil })
	return moved
}

// sec90TenantGarbage names every record below the owner workspace's
// journals and the tombstone directory, relative to the workspace, for a
// copy that garbles them.
func sec90TenantGarbage(t *testing.T, ws string) []string {
	t.Helper()
	var garbage []string
	for _, dir := range []string{persistentJournalName, tenantNetworkReleasedFamily, tenantNetworkRecoveryName} {
		for _, n := range sec90DirNames(t, filepath.Join(ws, dir)) {
			garbage = append(garbage, filepath.Join(dir, n))
		}
	}
	return garbage
}

// sec90TenantPruned fails unless the victim id left the pool and its
// tombstone (the released bytes) is in tombs.
func sec90TenantPruned(t *testing.T, s *sec90Tenant, pool, tombs, id string) {
	t.Helper()
	if got := historySuffixes(historyNames(t, pool), id); len(got) != 0 {
		t.Errorf("%s still holds %s%v", pool, id, got)
	}
	raw, err := os.ReadFile(filepath.Join(tombs, id+".json"))
	want, _ := json.Marshal(s.x.claims[id])
	if err != nil || string(raw) != string(want) {
		t.Errorf("%s: tombstone of %s %q (%v), want the released bytes", tombs, id, raw, err)
	}
}

// sec90TenantKept fails unless the victim id is still in the pool, whole,
// with no tombstone anywhere in the owner workspace or its moved copy.
func sec90TenantKept(t *testing.T, s *sec90Tenant, id string, tombs ...string) {
	t.Helper()
	if got := historySuffixes(historyNames(t, s.x.pool), id); !slices.Equal(got, []string{".active.json", ".intent.json", ".released.json"}) {
		t.Errorf("the pool holds %s%v", id, got)
	}
	for _, d := range append(tombs, s.tombDir()) {
		if _, err := os.Lstat(filepath.Join(d, id+".json")); !os.IsNotExist(err) {
			t.Errorf("%s holds a tombstone of a kept allocation: %v", d, err)
		}
	}
}

// SEC-90 slice 5d: every operation acts below the directory it opened. The
// opened directory (or the pinned workspace) is moved away inside the call;
// a copy takes its path ("replaced": its records are not records where a
// read by path would notice, or the record that decides the answer is
// missing from it) or nothing does ("missing"). The operation must give its
// answer from the moved tree, leave the tree at the path as it was, and make
// no barrier on it.
func TestSEC90Slice5dActsBelowOpenedDirectory(t *testing.T) {
	type moveCase struct {
		name   string
		phases []string
		// setup returns the operation, the directory whose open moves, the
		// path moved, the relative names a replacement copy garbles, the
		// names it drops, and a check of the moved tree.
		setup func(t *testing.T) (run func() error, opened, move string, garbage, drop []string, check func(t *testing.T, moved string))
	}
	both := []string{"replaced", "missing"}
	replaced := []string{"replaced"}
	type setupFunc = func(t *testing.T) (func() error, string, string, []string, []string, func(*testing.T, string))
	// victim plants one victim and returns the prune that must remove it.
	victim := func(split, tombstones bool, opened, move func(s *sec90Tenant) string, garbage func(t *testing.T, s *sec90Tenant) []string, check func(t *testing.T, s *sec90Tenant, id, moved string)) setupFunc {
		return func(t *testing.T) (func() error, string, string, []string, []string, func(*testing.T, string)) {
			s := newSEC90Tenant(t, split, tombstones)
			id := s.mustPlant(t)
			var g []string
			if garbage != nil {
				g = garbage(t, s)
			}
			return func() error { return s.pruneWant(1) }, opened(s), move(s), g, nil, func(t *testing.T, moved string) { check(t, s, id, moved) }
		}
	}
	// keeper plants one victim the owner's journal named dir keeps (an
	// open recovery, a pending restart): the copy at the path drops it.
	keeper := func(dir func(s *sec90Tenant) string, name func(id string) string) setupFunc {
		return func(t *testing.T) (func() error, string, string, []string, []string, func(*testing.T, string)) {
			s := newSEC90Tenant(t, false, true)
			id := s.mustPlant(t)
			if err := os.WriteFile(filepath.Join(dir(s), name(id)), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			return func() error { return s.pruneWant(0) }, dir(s), dir(s), nil, []string{name(id)}, func(t *testing.T, moved string) {
				sec90TenantKept(t, s, id, filepath.Join(filepath.Dir(moved), tenantNetworkReleasedFamily))
			}
		}
	}
	reader := func(opened, move func(s *sec90Tenant) string, garbage, drop func(s *sec90Tenant) []string, read func(s *sec90Tenant) error) setupFunc {
		return func(t *testing.T) (func() error, string, string, []string, []string, func(*testing.T, string)) {
			s := newSEC90Tenant(t, false, true)
			var g, d []string
			if garbage != nil {
				g = garbage(s)
			}
			if drop != nil {
				d = drop(s)
			}
			return func() error { return read(s) }, opened(s), move(s), g, d, nil
		}
	}
	ws := func(s *sec90Tenant) string { return s.ws }
	pool := func(s *sec90Tenant) string { return s.x.pool }
	net := func(s *sec90Tenant) string { return s.x.root }
	tombs := (*sec90Tenant).tombDir
	journal := (*sec90Tenant).journalDir
	poolGarbage := func(t *testing.T, s *sec90Tenant) []string { return sec90DirNames(t, s.x.pool) }
	rel := func(s *sec90Tenant, from string) []string {
		r, _ := filepath.Rel(from, s.tombPath())
		return []string{r}
	}
	cases := []moveCase{
		{"prune-pool", both, victim(false, true, pool, pool, poolGarbage, func(t *testing.T, s *sec90Tenant, id, moved string) {
			sec90TenantPruned(t, s, moved, s.tombDir(), id)
		})},
		// The network workspace moves when the prune pins it, after the
		// routes were read: the pool is read and edited below it.
		{"prune-network-workspace", replaced, victim(true, true, net, net, func(t *testing.T, s *sec90Tenant) []string {
			var g []string
			for _, n := range sec90DirNames(t, s.x.pool) {
				g = append(g, filepath.Join("persistent-network", n))
			}
			return g
		}, func(t *testing.T, s *sec90Tenant, id, moved string) {
			sec90TenantPruned(t, s, filepath.Join(moved, "persistent-network"), s.tombDir(), id)
		})},
		// The owner workspace moves when the prune pins it from its lock:
		// the history, the recoveries and the tombstones are read, and the
		// tombstone written, below it.
		{"prune-owner-workspace", replaced, victim(false, true, ws, ws, func(t *testing.T, s *sec90Tenant) []string { return sec90TenantGarbage(t, s.ws) }, func(t *testing.T, s *sec90Tenant, id, moved string) {
			sec90TenantPruned(t, s, s.x.pool, filepath.Join(moved, tenantNetworkReleasedFamily), id)
		})},
		{"prune-history", both, victim(false, true, journal, journal, func(t *testing.T, s *sec90Tenant) []string { return sec90DirNames(t, s.journalDir()) }, func(t *testing.T, s *sec90Tenant, id, moved string) {
			sec90TenantPruned(t, s, s.x.pool, s.tombDir(), id)
			sec90Holds(t, moved, nil)
			if !slices.Contains(sec90DirNames(t, moved), id+".stopped.json") {
				t.Errorf("the moved journal lost %s's stop", id)
			}
		})},
		// The tombstone directory is created and opened below the pinned
		// workspace: the tombstone is linked, and fsynced, in the directory
		// opened.
		{"prune-tombstones-created", both, victim(false, false, tombs, tombs, nil, func(t *testing.T, s *sec90Tenant, id, moved string) {
			sec90TenantPruned(t, s, s.x.pool, moved, id)
		})},
		{"prune-recovery", both, keeper((*sec90Tenant).recoveryDir, func(id string) string { return id + ".intent.json" })},
		{"prune-restarts", both, keeper((*sec90Tenant).restartsDir, func(id string) string { return id + ".json" })},
		{"tombstone-read", both, reader(tombs, tombs, func(s *sec90Tenant) []string { return []string{sec90TenantTomb + ".json"} }, nil, (*sec90Tenant).readTombstone)},
		{"tombstone-read-workspace", replaced, reader(ws, ws, func(s *sec90Tenant) []string { return rel(s, s.ws) }, nil, (*sec90Tenant).readTombstone)},
		// The setup guard: the copy at the path has no tombstone, so a guard
		// that looked it up by path would answer false.
		{"tombstoned-workspace", replaced, reader(net, net, nil, func(s *sec90Tenant) []string { return rel(s, s.x.root) }, (*sec90Tenant).tombstoned)},
		{"tombstoned-fleet", replaced, reader(func(s *sec90Tenant) string { return s.x.f.dir }, func(s *sec90Tenant) string { return s.x.f.dir }, nil, func(s *sec90Tenant) []string { return rel(s, s.x.f.dir) }, (*sec90Tenant).tombstoned)},
		{"tombstoned-owner", replaced, reader(ws, ws, nil, func(s *sec90Tenant) []string { return rel(s, s.ws) }, (*sec90Tenant).tombstoned)},
		{"tombstoned-tombstones", both, reader(tombs, tombs, nil, func(s *sec90Tenant) []string { return []string{sec90TenantTomb + ".json"} }, (*sec90Tenant).tombstoned)},
	}
	for _, c := range cases {
		for _, phase := range c.phases {
			t.Run(c.name+"/"+phase, func(t *testing.T) {
				if os.Geteuid() != 0 {
					t.Skip("the journals require root-owned ancestors")
				}
				run, opened, move, garbage, drop, check := c.setup(t)
				var copied map[string]string
				var hooked atomic.Bool
				moved := sec90OnTenantOpen(t, opened, move, func(moved string) {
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
				if err := sec90NoBarrierAfter(t, move, &hooked, run); err != nil {
					t.Fatalf("operation: %v", err)
				}
				persistentJournalOpenedHook, operationsJournalOpenedHook = nil, nil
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

// sec90TombstoneDirModes are tombstone directories the prune refuses, as its
// path form did (exactly mode 0700, the helper's user): group-readable, a
// foreign owner, and each of the setgid, sticky and setuid bits.
var sec90TombstoneDirModes = []struct {
	mode  os.FileMode
	owner int
}{{0o750, 0}, {0o700, 1000}, {0o700 | os.ModeSetgid, 0}, {0o700 | os.ModeSticky, 0}, {0o700 | os.ModeSetuid, 0}}

// SEC-90 slice 5d (rv1049): a tombstone directory that appears between the
// prune's read (absent) and its mkdirat (EEXIST) passes the same checks as
// one that was there all along. The directory is planted inside the
// prune's mkdir, with each refused mode or owner: the prune and its path
// form refuse it, and no allocation moves into it.
func TestSEC90Slice5dPruneChecksTombstoneDirectoryCreatedConcurrently(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, c := range sec90TombstoneDirModes {
		for _, path := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v-%d/path-%v", c.mode, c.owner, path), func(t *testing.T) {
				s := newSEC90Tenant(t, false, false)
				id := s.mustPlant(t)
				planted := false
				durableHook = func(op durableOp) error {
					if op.Kind == "mkdir" && op.Label == "tenant-network-tombstone-dir" && !op.Done && !planted {
						planted = true
						if err := os.Mkdir(s.tombDir(), 0o700); err != nil {
							t.Error(err)
						}
						if err := os.Chown(s.tombDir(), c.owner, c.owner); err != nil {
							t.Error(err)
						}
						if err := os.Chmod(s.tombDir(), c.mode); err != nil {
							t.Error(err)
						}
					}
					return nil
				}
				defer func() { durableHook = nil }()
				var err error
				if path {
					_, err = s.prunePath()
				} else {
					_, err = s.prune()
				}
				durableHook = nil
				if !planted {
					t.Fatal("the prune never created the tombstone directory")
				}
				if !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("a prune into a planted %v/%d tombstone directory: %v", c.mode, c.owner, err)
				}
				sec90TenantKept(t, s, id)
			})
		}
	}
}

// SEC-90 slice 5d (rv1049): the prune's check of an existing tombstone
// directory is the path form's exact mode 0700 (all of 07777) of the
// helper's user: each refused mode or owner refuses the prune, as its path
// form did, and the allocation stays in the pool.
func TestSEC90Slice5dPruneChecksExistingTombstoneDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, c := range sec90TombstoneDirModes {
		for _, path := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v-%d/path-%v", c.mode, c.owner, path), func(t *testing.T) {
				s := newSEC90Tenant(t, false, true)
				id := s.mustPlant(t)
				if err := os.Chown(s.tombDir(), c.owner, c.owner); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(s.tombDir(), c.mode); err != nil {
					t.Fatal(err)
				}
				var err error
				if path {
					_, err = s.prunePath()
				} else {
					_, err = s.prune()
				}
				if !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("prune with a %v/%d tombstone directory: %v", c.mode, c.owner, err)
				}
				sec90TenantKept(t, s, id)
			})
		}
	}
}

// SEC-90 slice 5d: the prune reads the tombstones below the directory it
// opened, and that directory must still be the one at its name when the read
// ends (as the path form required): moved away inside the read, with a copy
// at the path (byte-identical, or garbled), the prune refuses, leaves both
// trees and the pool as they were, and makes no barrier at the path.
func TestSEC90Slice5dPruneRefusesMovedTombstones(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, garble := range []bool{false, true} {
		t.Run(fmt.Sprintf("garbled-%v", garble), func(t *testing.T) {
			s := newSEC90Tenant(t, false, true)
			id := s.mustPlant(t)
			dir := s.tombDir()
			var copied map[string]string
			var hooked atomic.Bool
			moved := sec90OnTenantOpen(t, dir, dir, func(moved string) {
				var g []string
				if garble {
					g = []string{sec90TenantTomb + ".json"}
				}
				sec90CopyTree(t, moved, dir, g...)
				copied = sec90Tree(t, dir)
				hooked.Store(true)
			})
			was := sec90Tree(t, dir)
			err := sec90NoBarrierAfter(t, dir, &hooked, func() error { return s.pruneWant(0) })
			persistentJournalOpenedHook = nil
			if !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("a prune whose tombstone directory moved: %v", err)
			}
			if got := sec90Tree(t, dir); !maps.Equal(got, copied) {
				t.Errorf("the copy at the path changed:\n  was %v\n  now %v", copied, got)
			}
			if got := sec90Tree(t, moved); !maps.Equal(got, was) {
				t.Errorf("the moved directory changed:\n  was %v\n  now %v", was, got)
			}
			sec90TenantKept(t, s, id, moved)
		})
	}
}

// SEC-90 slice 5d: the prune acts below the owner workspace it locked, not
// one it opens again by path. The locked workspace is moved away between the
// lock and the pin (persistentWorkspaceLockedHook) and a copy whose records
// are not records takes its path: the prune must remove the victim, write
// its tombstone in the moved workspace, leave the copy as it was and make no
// barrier on it.
func TestSEC90Slice5dActsBelowLockedWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	// live: the owner's live session holds the lock in this process; tombs:
	// the owner has a tombstone directory (without one, the prune creates it
	// below the moved workspace).
	for _, c := range []struct{ live, tombs bool }{{false, true}, {true, true}, {false, false}} {
		live := c.live
		t.Run(fmt.Sprintf("live-%v/tombstones-%v", c.live, c.tombs), func(t *testing.T) {
			s := newSEC90Tenant(t, false, c.tombs)
			id := s.mustPlant(t)
			if live {
				tenantLiveOwner(t, s.x, s.owner)
			}
			ws := s.ws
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
				sec90CopyTree(t, moved, ws, sec90TenantGarbage(t, moved)...)
				*copied = sec90Tree(t, ws)
			}
			t.Cleanup(func() { persistentWorkspaceLockedHook = nil })
			if err := sec90NoBarrierAt(t, ws, func() error { return s.pruneWant(1) }); err != nil {
				t.Fatal(err)
			}
			if *copied == nil {
				t.Fatal("the prune did not reach the seam between its lock and its pin")
			}
			if got := sec90Tree(t, ws); !maps.Equal(got, *copied) {
				t.Errorf("the copy at the path changed:\n  was %v\n  now %v", *copied, got)
			}
			sec90TenantPruned(t, s, s.x.pool, filepath.Join(moved, tenantNetworkReleasedFamily), id)
		})
	}
}

// sec90Slice5dOp is one of the slice's operations on a fresh fixture with
// the directories it checks; run is repeatable.
type sec90Slice5dOp struct {
	name  string
	build func(t *testing.T, path bool) (s *sec90Tenant, dirs map[string]string, run func() error)
}

func sec90Slice5dOps() []sec90Slice5dOp {
	ownerDirs := func(s *sec90Tenant) map[string]string {
		return map[string]string{"workspace": s.ws, "journal": s.journalDir(), "tombstones": s.tombDir(), "recovery": s.recoveryDir(), "restarts": s.restartsDir(), "pool": s.x.pool, "network": s.x.root}
	}
	prune := func(s *sec90Tenant, path bool) func() error {
		if path {
			return func() error { _, err := s.prunePath(); return err }
		}
		return func() error { _, err := s.prune(); return err }
	}
	return []sec90Slice5dOp{
		// The first call removes the planted victim; later calls read every
		// directory and remove nothing.
		{"prune", func(t *testing.T, path bool) (*sec90Tenant, map[string]string, func() error) {
			s := newSEC90Tenant(t, true, true)
			s.mustPlant(t)
			return s, ownerDirs(s), prune(s, path)
		}},
		{"tombstone-read", func(t *testing.T, path bool) (*sec90Tenant, map[string]string, func() error) {
			s := newSEC90Tenant(t, false, true)
			return s, map[string]string{"workspace": s.ws, "tombstones": s.tombDir()}, func() error { return s.readTombstoneWith(path) }
		}},
		{"tombstoned", func(t *testing.T, path bool) (*sec90Tenant, map[string]string, func() error) {
			s := newSEC90Tenant(t, false, true)
			return s, map[string]string{"network": s.x.root, "fleet": s.x.f.dir, "workspace": s.ws, "tombstones": s.tombDir()}, func() error { return s.tombstonedWith(path) }
		}},
	}
}

// sec90TenantTree is the network workspace's tree and, when the fleet is
// apart, the fleet's.
func sec90TenantTree(t *testing.T, s *sec90Tenant) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, root := range []string{s.x.root, s.fleetRoot} {
		for k, v := range sec90Tree(t, root) {
			out[root+":"+k] = v
		}
	}
	return out
}

// sec90Kind classifies an answer for the comparisons with the path forms.
func sec90Kind(err error) string {
	switch {
	case err == nil:
		return "ok"
	case os.IsNotExist(err):
		return "not-found"
	case errors.Is(err, ErrRecoveryRequired):
		return "recovery"
	case errors.Is(err, errUntrustedNamespace):
		return "untrusted"
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return "errno " + errno.Error()
	}
	return "other: " + err.Error()
}

// SEC-90 slice 5d: every operation checks each directory on its descriptor
// as its path form checked it by path. For each directory and each mode or
// owner, the product and its path form run on identical fixtures and must
// give the same answer: the workspace as trusted checks it (root-owned, not
// group- or other-writable), the lifecycle journal as a private journal
// (mode bits 0700), the tombstone directory and the pool with exactly mode
// 0700 in the prune (mode bits 0700 in the recovery's read), the network
// workspace as the pool reader's private root, and the restart and recovery
// journals, and the setup guard's directories, with no check. A refused
// operation leaves the tree as it was, and the restored tree works again.
func TestSEC90Slice5dChecksMatchPathForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	type check struct {
		mode  os.FileMode
		owner int
	}
	checks := []check{{0o750, 0}, {0o711, 0}, {0o720, 0}, {0o702, 0}, {0o777, 0}, {0o700, 1000}, {0o700 | os.ModeSetgid, 0}}
	refusals := 0
	for _, op := range sec90Slice5dOps() {
		_, dirs, _ := op.build(t, false)
		for _, which := range slices.Sorted(maps.Keys(dirs)) {
			for _, c := range checks {
				t.Run(fmt.Sprintf("%s/%s/%o-%d", op.name, which, c.mode, c.owner), func(t *testing.T) {
					var answers [2]error
					for i, path := range []bool{false, true} {
						s, dirs, run := op.build(t, path)
						if err := run(); err != nil {
							t.Fatal(err)
						}
						target := dirs[which]
						if err := os.Chown(target, c.owner, c.owner); err != nil {
							t.Fatal(err)
						}
						if err := os.Chmod(target, c.mode); err != nil {
							t.Fatal(err)
						}
						before := sec90TenantTree(t, s)
						answers[i] = run()
						after := sec90TenantTree(t, s)
						if err := os.Chown(target, 0, 0); err != nil {
							t.Fatal(err)
						}
						if err := os.Chmod(target, 0o700); err != nil {
							t.Fatal(err)
						}
						if answers[i] != nil {
							if !maps.Equal(before, after) {
								t.Errorf("path %v: the refused operation changed the tree", path)
							}
							if err := run(); err != nil {
								t.Errorf("path %v: restored: %v", path, err)
							}
						}
					}
					if sec90Kind(answers[0]) != sec90Kind(answers[1]) {
						t.Errorf("%v (%s), the path form %v (%s)", answers[0], sec90Kind(answers[0]), answers[1], sec90Kind(answers[1]))
					}
					if answers[0] != nil {
						refusals++
						if !sec90Typed(answers[0]) {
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

// SEC-90 slice 5d: the checks are made on the descriptors, not repeated on
// the path. Right after a directory with a check is opened it is moved away
// and made group-writable, and a copy that passes every check takes its
// path: the operation refuses, and neither tree changes.
func TestSEC90Slice5dChecksPinnedDirectories(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	for _, c := range []struct {
		op, which string
	}{{"prune", "workspace"}, {"prune", "journal"}, {"prune", "tombstones"}, {"prune", "pool"}, {"prune", "network"}, {"tombstone-read", "tombstones"}} {
		t.Run(c.op+"/"+c.which, func(t *testing.T) {
			var op sec90Slice5dOp
			for _, o := range sec90Slice5dOps() {
				if o.name == c.op {
					op = o
				}
			}
			s, dirs, run := op.build(t, false)
			if err := run(); err != nil {
				t.Fatal(err)
			}
			target := dirs[c.which]
			var copied map[string]string
			moved := sec90OnTenantOpen(t, target, target, func(moved string) {
				sec90CopyTree(t, moved, target)
				copied = sec90Tree(t, target)
				if err := os.Chmod(moved, 0o720); err != nil {
					t.Error(err)
				}
			})
			t.Cleanup(func() { os.Chmod(moved, 0o700) })
			was := sec90Tree(t, target)
			err := run()
			persistentJournalOpenedHook, operationsJournalOpenedHook = nil, nil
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
			_ = s
		})
	}
}

// SEC-90 slice 5d: the readers keep their answers at the edges, each against
// its path form: a directory missing gives the same answer. A directory that
// is a symlink or a file may change the answer, but only to a typed refusal:
// the path forms followed a symlinked recovery or restart journal, workspace,
// fleet or owner directory, or refused with the kernel's error, and never
// accepted where the product refuses.
func TestSEC90Slice5dReaderEdges(t *testing.T) {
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
	answer := func(err error, removed int) string {
		if err == nil {
			return fmt.Sprintf("ok %d", removed)
		}
		return sec90Kind(err)
	}
	for _, op := range sec90Slice5dOps() {
		_, dirs, _ := op.build(t, false)
		for _, which := range slices.Sorted(maps.Keys(dirs)) {
			for _, name := range slices.Sorted(maps.Keys(swap)) {
				t.Run(op.name+"/"+which+"/"+name, func(t *testing.T) {
					var answers [2]string
					var errs [2]error
					for i, path := range []bool{false, true} {
						s, dirs, run := op.build(t, path)
						swap[name](t, dirs[which])
						removed := 0
						if op.name == "prune" {
							var r tenantNetworkPruneResult
							if path {
								r, errs[i] = s.prunePath()
							} else {
								r, errs[i] = s.prune()
							}
							removed = r.Occupancy.Removed
						} else {
							errs[i] = run()
						}
						answers[i] = answer(errs[i], removed)
					}
					if answers[0] == answers[1] {
						return
					}
					if name == "missing" {
						t.Errorf("%s, the path form %s", answers[0], answers[1])
						return
					}
					// Changed: only to a typed refusal, from an answer through
					// the symlink or the kernel's refusal.
					if !sec90Typed(errs[0]) || errs[1] != nil && sec90Typed(errs[1]) {
						t.Errorf("%s (%v), the path form %s (%v)", answers[0], errs[0], answers[1], errs[1])
					}
					t.Logf("changed: %s, the path form %s", answers[0], answers[1])
				})
			}
		}
	}
	// An empty tombstone directory holds no tombstone: the prune removes
	// the victim into it, and the guards find none.
	t.Run("empty-tombstones", func(t *testing.T) {
		s := newSEC90Tenant(t, false, false)
		if err := os.Mkdir(s.tombDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readTenantNetworkTombstone(s.ws, sec90TenantTomb); !os.IsNotExist(err) {
			t.Errorf("tombstone of an empty directory: %v", err)
		}
		id := s.mustPlant(t)
		if err := s.pruneWant(1); err != nil {
			t.Fatal(err)
		}
		sec90TenantPruned(t, s, s.x.pool, s.tombDir(), id)
	})
	// An ID that is not an operation ID is refused before any open.
	t.Run("invalid-id", func(t *testing.T) {
		s := newSEC90Tenant(t, false, true)
		if _, _, err := readTenantNetworkTombstone(s.ws, "../"+sec90TenantTomb); !errors.Is(err, ErrInvalid) {
			t.Errorf("invalid id: %v", err)
		}
	})
}

// SEC-90 slice 5d: the tombstone listing is bounded as before: the prune
// reads 1024 tombstones and refuses 1025. Every tombstone is a valid
// tombstone of a route of the owner, so a listing one entry too wide would
// accept the 1025th, and one too narrow would refuse 1024.
func TestSEC90Slice5dTombstoneListingBound(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	s := newSEC90Tenant(t, false, true)
	uid := s.x.uids[s.owner]
	add := func(i int) {
		id := tenantID("c", i)
		route := fleetEntry{Version: 1, Owner: s.owner, OperationID: id, CommandSHA256: strings.Repeat("c", 64), NetworkMode: "restricted_ipv4_egress", ProfileSHA256: profileHash(s.x.f.p), RuntimeUID: uid, RuntimeGID: s.x.f.limits.GIDBase + (uid - s.x.f.limits.UIDBase)}
		raw, err := json.Marshal(route)
		if err == nil {
			err = os.WriteFile(filepath.Join(s.x.f.dir, id+".json"), raw, 0o600)
		}
		if err == nil {
			raw, err = json.Marshal(tenantClaim(id, 1, s.old, false))
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(s.tombDir(), id+".json"), raw, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i < persistentNetworkRecords; i++ {
		add(i)
	}
	if n := len(sec90DirNames(t, s.tombDir())); n != persistentNetworkRecords {
		t.Fatalf("fixture holds %d tombstones", n)
	}
	if err := s.pruneWant(0); err != nil {
		t.Fatalf("%d tombstones: %v", persistentNetworkRecords, err)
	}
	add(persistentNetworkRecords)
	if err := s.pruneWant(0); !errors.Is(err, ErrRecoveryRequired) {
		t.Errorf("%d tombstones: %v, want ErrRecoveryRequired", persistentNetworkRecords+1, err)
	}
}

// SEC-90 slice 5d: every operation closes the descriptors it opens. The
// garbage collector is off while descriptors are counted, so an *os.File
// left to its finalizer counts as a leak.
func TestSEC90Slice5dClosesDescriptors(t *testing.T) {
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
	for _, op := range sec90Slice5dOps() {
		t.Run(op.name, func(t *testing.T) {
			_, _, run := op.build(t, false)
			if err := run(); err != nil {
				t.Fatal(err)
			}
			count(t, run, false)
		})
		_, dirs, _ := op.build(t, false)
		for _, which := range slices.Sorted(maps.Keys(dirs)) {
			if which == "recovery" || which == "restarts" || op.name == "tombstoned" {
				continue // no check refuses a mode there
			}
			if op.name == "tombstone-read" && which == "workspace" {
				continue
			}
			t.Run(op.name+"/refused-"+which, func(t *testing.T) {
				_, dirs, run := op.build(t, false)
				if err := run(); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dirs[which], 0o720); err != nil {
					t.Fatal(err)
				}
				defer os.Chmod(dirs[which], 0o700)
				count(t, run, true)
			})
		}
	}
	// The setup guard's refusal after it opened every directory: a route
	// that is not a route.
	t.Run("tombstoned/refused-route", func(t *testing.T) {
		s := newSEC90Tenant(t, false, true)
		if err := os.WriteFile(filepath.Join(s.x.f.dir, sec90TenantTomb+".json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		count(t, s.tombstoned, true)
	})
	// A prune that removes a victim on every call, its tombstone directory
	// created by the first.
	t.Run("prune-victims", func(t *testing.T) {
		s := newSEC90Tenant(t, false, false)
		s.mustPlant(t)
		if err := s.pruneWant(1); err != nil {
			t.Fatal(err)
		}
		s.tombs = sec90Genuine(t, s.tombDir())
		count(t, func() error {
			if err := s.batch(); err != nil || s.pending != "" {
				return fmt.Errorf("batch left %q: %v", s.pending, err)
			}
			return nil
		}, false)
	})
	// A refusal after the tombstones were read: the D3 read of a victim's
	// stop fails.
	t.Run("prune/refused-stop", func(t *testing.T) {
		s := newSEC90Tenant(t, false, true)
		id := s.mustPlant(t)
		durableHook = func(op durableOp) error {
			if op.Kind == "fsync" && op.Label == "read:"+id+".stopped.json" && !op.Done {
				return syscall.EIO
			}
			return nil
		}
		defer func() { durableHook = nil }()
		count(t, func() error { _, err := s.prune(); return err }, true)
	})
}

// SEC-90 slice 5d: crash consistency is unchanged. The prune and the
// recovery's tombstone read and their path forms (the base's code,
// sec90_slice5d_path_forms_linux_test.go) run on identical fixtures; their
// durable traces (every create, write, fsync, link, directory fsync and
// unlink, the directory each acts on, and the tree when it runs) must be
// equal. The setup guard makes no durable operation, as before.
func TestSEC90Slice5dBarriersMatchPathForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	prune := func(s *sec90Tenant, path bool) func() error {
		return func() error {
			var err error
			if path {
				_, err = s.prunePath()
			} else {
				_, err = s.prune()
			}
			return err
		}
	}
	rows := []struct {
		name string
		run  func(t *testing.T, path bool) (string, func() error)
	}{
		{"prune-first-tombstone", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Tenant(t, false, false)
			s.mustPlant(t)
			return s.x.root, prune(s, path)
		}},
		{"prune-existing-tombstones", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Tenant(t, false, true)
			s.mustPlant(t)
			s.mustPlant(t)
			return s.x.root, prune(s, path)
		}},
		// An interrupted prune left a midpoint: the tombstone and the
		// released record. The prune resumes it.
		{"prune-midpoint", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Tenant(t, false, true)
			id := s.mustPlant(t)
			if err := writeExclusiveAt(s.tombs, id+".json", s.x.claims[id]); err != nil {
				t.Fatal(err)
			}
			sec90Collect(s.pool, id+".intent.json", id+".active.json")
			return s.x.root, prune(s, path)
		}},
		{"prune-nothing", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Tenant(t, false, true)
			return s.x.root, prune(s, path)
		}},
		{"tombstone-read", func(t *testing.T, path bool) (string, func() error) {
			s := newSEC90Tenant(t, false, true)
			return s.x.root, func() error { return s.readTombstoneWith(path) }
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			var traces [2][]sec90TraceOp
			for i, path := range []bool{false, true} {
				root, run := row.run(t, path)
				traces[i] = sec90Slice5dTrace(t, root, run)
			}
			if len(traces[0]) == 0 {
				t.Fatal("no durable operation")
			}
			if !slices.Equal(traces[0], traces[1]) {
				t.Errorf("the durable trace differs from the path form's:\n  product %+v\n  path    %+v", traces[0], traces[1])
			}
		})
	}
	t.Run("tombstoned", func(t *testing.T) {
		for _, path := range []bool{false, true} {
			s := newSEC90Tenant(t, false, true)
			if trace := sec90Slice5dTrace(t, s.x.root, func() error { return s.tombstonedWith(path) }); len(trace) != 0 {
				t.Errorf("path %v: made durable operations %+v", path, trace)
			}
		}
	})
	// The first tombstone, exactly: the stop's durable read, the tombstone
	// directory and its entry, the tombstone and its link, the step-1
	// barriers, then the pool steps.
	t.Run("prune-first-exact", func(t *testing.T) {
		s := newSEC90Tenant(t, false, false)
		id := s.mustPlant(t)
		trace := sec90Slice5dTrace(t, s.x.root, prune(s, false))
		var got []string
		for _, op := range trace {
			got = append(got, op.kind+" "+op.label+" "+op.at)
		}
		ws, _ := filepath.Rel(s.x.root, s.ws)
		j, d, p := filepath.Join(ws, persistentJournalName), filepath.Join(ws, tenantNetworkReleasedFamily), "persistent-network"
		tl := "tenant-network-tombstone:" + id + ".json"
		want := []string{
			"fsync read:" + id + ".stopped.json " + j + "/" + id + ".stopped.json", "dirfsync dir:persistent " + j,
			"mkdir tenant-network-tombstone-dir ", "dirfsync tenant-network-tombstone-dir " + ws,
			"write " + tl + " " + d + "/#tmpfile", "fsync " + tl + " " + d + "/#tmpfile", "link " + tl + " ",
			"dirfsync tenant-network-tombstone " + d, "dirfsync tenant-network-tombstone-dir " + ws,
			"unlink tenant-network-pool:" + id + ".active.json ", "unlink tenant-network-pool:" + id + ".intent.json ", "dirfsync tenant-network-pool " + p,
			"unlink tenant-network-released:" + id + ".released.json ", "dirfsync tenant-network-released " + p,
		}
		// The pool's own durable reads come first: they read every record.
		var tail []string
		for i, g := range got {
			if strings.HasPrefix(g, "fsync read:"+id+".stopped.json") {
				tail = got[i:]
				break
			}
		}
		// The pool's earlier records go in listing order.
		if len(tail) == len(want) {
			slices.Sort(tail[9:11])
		}
		if !slices.Equal(tail, want) {
			t.Errorf("first tombstone trace\n  got  %q\n  want %q", tail, want)
		}
	})
}

// sec90Slice5dTrace is sec90Slice4Trace with the unnamed tombstone inode's
// descriptor path (an O_TMPFILE's "#<inode> (deleted)") made stable.
func sec90Slice5dTrace(t *testing.T, root string, run func() error) []sec90TraceOp {
	t.Helper()
	trace := sec90Slice4Trace(t, root, run)
	for i := range trace {
		trace[i].at = sec90TmpfileName.ReplaceAllString(trace[i].at, "#tmpfile")
	}
	return trace
}

var sec90TmpfileName = regexp.MustCompile(`#[0-9]+ \(deleted\)$`)

// sec90Slice5dGuardRules are slice 5d's: the owner journals the prune opens
// below the pinned owner workspace and the directories the setup guard
// opens below the pinned network workspace.
func sec90Slice5dGuardRules() sec90GuardRules {
	return sec90GuardRules{
		journals: map[string]string{
			"tenantNetworkReleasedFamily": tenantNetworkReleasedFamily, "persistentJournalName": persistentJournalName,
			"tenantNetworkRestartsName": tenantNetworkRestartsName, "tenantNetworkRecoveryName": tenantNetworkRecoveryName,
			"poolDir": "persistent-network", "fleetDir": "fleet",
		},
		descriptorJournal: map[string]bool{"openTenantOwnerDir": true, "tenantOwnerDirEmpty": true, "openPersistentJournal": true, "openPersistentJournalIfExists": true, "mkdirJournalAt": true, "sameJournalEntry": true},
		workspaceCallees: map[string]bool{
			"pinPersistentWorkspace": true, "pinTenantWorkspace": true, "checkpointLifecycleFence": true,
			"openQualificationHistoryPool": true, "tenantNetworkPoolPresent": true, "tenantNetworkSnapshotsPending": true,
		},
		workspaceFields: map[string]bool{"wsPath": true},
		// pinTenantWorkspace opens the workspace it is given without
		// following a final symlink; the tombstone is created in, and linked
		// into, the directory descriptor through /proc/self/fd.
		extraWorkspaceCallees: map[string]map[string]bool{"pinTenantWorkspace": {"openJournalRoot": true}},
		allowedBanned:         map[string]map[string]bool{"pinTenantWorkspace": {"openJournalRoot": true}, "writeTenantNetworkTombstone": {"unix.Openat": true, "unix.Linkat": true}},
	}
}

// sec90Slice5dGuarded are the slice's functions, by file.
var sec90Slice5dGuarded = map[string]map[string]bool{
	"tenant_network_retention_linux.go": {"readTenantNetworkTombstone": true, "tenantNetworkTombstoned": true, "writeTenantNetworkTombstone": true, "pruneTenantNetworkHistoryLocked": true, "holdTenantNetworkOwner": true, "tenantNetworkOpenRecoveries": true, "readTombstones": true, "ensureTombstoneDirectory": true},
	"tenant_network_journal_linux.go":   {"openTenantOwnerDir": true, "openTenantTombstones": true, "pinTenantWorkspace": true, "tenantOwnerDirEmpty": true},
}

// SEC-90 slice 5d: the slice's functions use no path primitive of the
// journals: no record is created, read, checked or fsynced, and no directory
// created, checked or listed, by path, none takes a path primitive as a
// value or through a renamed import, and the owner workspace's path is given
// only to the lock's fence and the pin (the 5b guard, with this slice's
// journals and helpers).
func TestSEC90Slice5dJournalPathPrimitivesGuard(t *testing.T) {
	fset := token.NewFileSet()
	seen, want := 0, 0
	for file, names := range sec90Slice5dGuarded {
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		found, bad := sec90JournalGuardViolations(fset, f, names, sec90Slice5dGuardRules())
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

// SEC-90 slice 5d: the guard rejects the bypasses of the slice's functions:
// a tombstone directory checked by path, a record read by path, the owner
// workspace's path given to another helper, a directory opened through the
// fleet path, and a path fsync.
func TestSEC90Slice5dJournalPathPrimitivesGuardRejectsBypasses(t *testing.T) {
	const header = "package hostruntime\n\nimport (\n\t\"os\"\n\t\"path/filepath\"\n\n\t\"golang.org/x/sys/unix\"\n)\n\nvar _ = os.Getpid\nvar _ = filepath.Join\nvar _ = unix.Getpid\n\n"
	names := map[string]bool{"readTombstones": true, "holdTenantNetworkOwner": true, "tenantNetworkTombstoned": true, "pruneTenantNetworkHistoryLocked": true}
	for _, c := range []struct{ name, src string }{
		{"tombstones checked by path", `func (o *tenantNetworkOwner) readTombstones() error {
	_, e := os.Lstat(filepath.Join(o.wsPath, tenantNetworkReleasedFamily))
	return e
}`},
		{"record read by path", `func (o *tenantNetworkOwner) readTombstones(dir string) error {
	_, e := readJournalFile(dir, true)
	return e
}`},
		{"owner path to another helper", `func (f *PersistentFleet) holdTenantNetworkOwner(o *tenantNetworkOwner) error {
	_, e := tenantNetworkOpenRecoveriesByPath(o.wsPath)
	return e
}`},
		{"directory name outside a descriptor open", `func tenantNetworkTombstoned(root *os.File) error {
	_, e := readJournalAt(root, "fleet/x.json", false)
	return e
}`},
		{"path fsync", `func (f *PersistentFleet) pruneTenantNetworkHistoryLocked(dir string) error {
	return syncDir(dir)
}`},
		{"unix open of a journal", `func (o *tenantNetworkOwner) readTombstones(path string) error {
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
			found, bad := sec90JournalGuardViolations(fset, f, names, sec90Slice5dGuardRules())
			if found != 1 || len(bad) == 0 {
				t.Fatalf("guard accepted the bypass (%d functions found)", found)
			}
		})
	}
}

// SEC-90 slice 5d: a tombstone directory exchanged with a relative symlink
// that stays beneath the owner workspace (RESOLVE_BENEATH alone would not
// refuse it) is never followed by the prune.
func TestSEC90TenantPruneRefusesSymlinkBeneathWorkspace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the journals require root-owned ancestors")
	}
	s := newSEC90Tenant(t, false, true)
	other := s.tombDir() + "-other"
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	alt := filepath.Join(s.ws, "alt")
	if err := os.Symlink(filepath.Base(other), alt); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	if bad := hostpathtest.ExchangeLoop(t, s.tombDir(), alt, 2*time.Second, func() string {
		mu.Lock()
		defer mu.Unlock()
		if err := s.batch(); err != nil && !sec65Recovery(err) {
			return "untyped refusal: " + err.Error()
		}
		if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
			return "published a tombstone through a symlink beneath the workspace"
		}
		return ""
	}); bad != "" {
		t.Fatal(bad)
	}
}
