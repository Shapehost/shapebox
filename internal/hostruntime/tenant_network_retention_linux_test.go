//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// tenantFixture is a fleet root with restricted owners, their persistent
// history and routes, and a shared network pool, all written with the
// production writers. The fleet is a literal (as the other matrix fixtures
// build it): the prune needs routes, owner workspaces and the pool, never a
// runtime.
type tenantFixture struct {
	f      *PersistentFleet
	root   string
	pool   string
	now    time.Time
	claims map[string]poolClaim
	owner  map[string]string // allocation -> owner
	uids   map[string]uint32
}

func newTenantFixture(t testing.TB) *tenantFixture {
	t.Helper()
	tt, ok := t.(*testing.T)
	if !ok {
		t.Fatal("fixture needs *testing.T")
	}
	p, _ := fixture(tt)
	// The pool reader requires a private root workspace.
	if err := os.Chmod(p.Workspace, 0700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(p.Workspace, "fleet")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pool := filepath.Join(p.Workspace, "persistent-network")
	if err := os.Mkdir(pool, 0700); err != nil {
		t.Fatal(err)
	}
	f := &PersistentFleet{ctx: context.Background(), p: p, dir: dir, limits: FleetLimits{UIDBase: 200000, GIDBase: 300000, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 1536}, managers: map[string]*PersistentManager{}}
	return &tenantFixture{f: f, root: p.Workspace, pool: pool, now: time.Now().UTC().Truncate(time.Second), claims: map[string]poolClaim{}, owner: map[string]string{}, uids: map[string]uint32{}}
}

func tenantID(prefix string, i int) string {
	return fmt.Sprintf("%s%0*d", prefix, 32-len(prefix), i)
}

// route writes fleet/<id>.json for owner (creating the owner, whose own
// route is its first operation, when needed).
func (x *tenantFixture) route(t testing.TB, owner, id string) fleetEntry {
	t.Helper()
	uid, ok := x.uids[owner]
	if !ok {
		uid = x.f.limits.UIDBase + uint32(len(x.uids))
		x.uids[owner] = uid
		if err := os.Mkdir(filepath.Join(x.f.dir, owner), 0700); err != nil {
			t.Fatal(err)
		}
		if id != owner {
			x.route(t, owner, owner)
		}
	}
	v := fleetEntry{Version: 1, Owner: owner, OperationID: id, CommandSHA256: strings.Repeat("c", 64), NetworkMode: "restricted_ipv4_egress", ProfileSHA256: profileHash(x.f.p), RuntimeUID: uid, RuntimeGID: x.f.limits.GIDBase + (uid - x.f.limits.UIDBase)}
	if _, err := os.Lstat(filepath.Join(x.f.dir, id+".json")); err == nil {
		return v
	}
	if err := writeExclusive(x.f.dir, id+".json", v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (x *tenantFixture) ownerProfile(owner string) Profile {
	raw, _ := os.ReadFile(filepath.Join(x.f.dir, owner+".json"))
	var v fleetEntry
	_ = json.Unmarshal(raw, &v)
	return x.f.ownerProfile(v)
}

// stop writes a cleaned stop of id (a failed clean start's shape: no startup
// proof), stopped at at.
func (x *tenantFixture) stop(t testing.TB, owner, id string, at time.Time) {
	t.Helper()
	p := x.ownerProfile(owner)
	dir := filepath.Join(p.Workspace, "persistent")
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	s := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: id, CommandSHA256: strings.Repeat("c", 64), ProfileSHA256: profileHash(p), State: "starting", NetworkMode: "restricted_ipv4_egress", StartedAt: at.Add(-time.Minute)}
	if err := writeExclusive(dir, id+".intent.json", s); err != nil {
		t.Fatal(err)
	}
	end := at
	s.State, s.StoppedAt = "stopped", &end
	s.Evidence.CleanupVerified = true
	if err := writeExclusive(dir, id+".stopped.json", s); err != nil {
		t.Fatal(err)
	}
}

func tenantClaim(id string, slot int, at time.Time, restore bool) poolClaim {
	c := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: slot, Owner: strings.Repeat("a", 64), Uplink: "eth0", CreatedAt: at, HostPolicySHA256: strings.Repeat("d", 64), NamespacePolicySHA256: strings.Repeat("e", 64), HostIfIndex: 12}
	if restore {
		c.InnerIfIndex, c.TapIfIndex, c.NamespaceDevice, c.NamespaceInode, c.TapMAC = 2, 3, 4, 5, "02:00:00:00:00:01"
	}
	return c
}

// tenantPhases is the complete record set of a released claim.
func tenantPhases(restore bool) []string {
	if restore {
		return []string{".activation-intent.json", ".active.json", ".intent.json", ".released.json", ".staged.json"}
	}
	return []string{".active.json", ".intent.json", ".released.json"}
}

// alloc writes c's pool records: the complete released set, or (released
// false) intent and active only.
func (x *tenantFixture) alloc(t testing.TB, owner string, c poolClaim, released bool) {
	t.Helper()
	x.claims[c.ID], x.owner[c.ID] = c, owner
	restore := c.stageValid()
	for _, phase := range tenantPhases(restore) {
		if phase == ".released.json" && !released {
			continue
		}
		v := c
		if phase == ".intent.json" {
			v = poolBase(c)
		}
		if err := writeExclusive(x.pool, c.ID+phase, v); err != nil {
			t.Fatal(err)
		}
	}
}

func (x *tenantFixture) tombstoneDir(owner string) string {
	return filepath.Join(x.f.dir, owner, tenantNetworkReleasedFamily)
}

// tombstone writes id's tombstone as an interrupted prune left it.
func (x *tenantFixture) tombstone(t testing.TB, owner, id string) {
	t.Helper()
	dir := x.tombstoneDir(owner)
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	if err := writeExclusive(dir, id+".json", x.claims[id]); err != nil {
		t.Fatal(err)
	}
}

// listing is every pool record and tombstone, as dir/name.
func (x *tenantFixture) listing(t testing.TB) []string {
	t.Helper()
	var out []string
	for _, name := range historyNames(t, x.pool) {
		out = append(out, "persistent-network/"+name)
	}
	owners, err := os.ReadDir(x.f.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range owners {
		if !o.IsDir() {
			continue
		}
		entries, err := os.ReadDir(x.tombstoneDir(o.Name()))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			out = append(out, o.Name()+"/"+tenantNetworkReleasedFamily+"/"+e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// tenantPruneCase is the matrix fixture:
//
//   - owner A: a00..a02 old cleaned stops (victims); a03 stopped an hour ago
//     (recent); a04 no persistent record (no_terminal); a05 active bytes not
//     the released bytes (byte_mismatch); a06 a failed setup's base-shaped
//     set (base_shaped); a07 a T3 midpoint and a08 a T4 tombstone left by an
//     earlier prune; a09..a22 the newest allocations (kept);
//   - owner B: b01 an old restore (staged) allocation (kept: phase 1 never
//     prunes a stage-shaped set); b02, b03 the owner's two newest (kept);
//     b04 an old plain allocation (victim: B's tombstone directory is new);
//   - owner D: checkpoint history (lifecycle fence): da..dc released (the two
//     newest kept as the owner's newest, da as owner_fenced), d1 an
//     unreleased allocation (never touched);
//   - one released qualification allocation (never touched).
type tenantPruneCase struct {
	x       *tenantFixture
	victims []string // allocations whose pool records the prune removes
	want    []string // the listing after the prune
	initial map[string][]string
}

func newTenantPruneCase(t testing.TB) *tenantPruneCase {
	t.Helper()
	x := newTenantFixture(t)
	old := x.now.Add(-72 * time.Hour)
	ownerA, ownerB, ownerD := tenantID("a", 999), tenantID("b", 999), tenantID("d", 999)
	slot := 0
	next := func() int { slot++; return slot%persistentNetworkSlots + 1 }
	at := func(i int) time.Time { return old.Add(time.Duration(i) * time.Minute) }
	x.route(t, ownerA, ownerA)
	x.stop(t, ownerA, ownerA, old.Add(-time.Hour))
	x.route(t, ownerB, ownerB)
	x.stop(t, ownerB, ownerB, old.Add(-time.Hour))
	x.route(t, ownerD, ownerD)
	// B's restore is the oldest allocation.
	b01 := tenantID("b", 1)
	x.route(t, ownerB, b01)
	x.stop(t, ownerB, b01, at(1).Add(time.Hour))
	x.alloc(t, ownerB, tenantClaim(b01, next(), at(1), true), true)
	for i := 0; i <= 22; i++ {
		id := tenantID("a", i)
		x.route(t, ownerA, id)
		created := at(10 + i)
		if i >= 9 {
			created = x.now.Add(-30 * time.Hour).Add(time.Duration(i) * time.Minute)
		}
		switch i {
		case 3:
			x.stop(t, ownerA, id, x.now.Add(-time.Hour))
		case 4:
		default:
			x.stop(t, ownerA, id, created.Add(time.Hour))
		}
		c := tenantClaim(id, next(), created, false)
		switch i {
		case 5:
			x.alloc(t, ownerA, c, true)
			raw, _ := json.Marshal(c)
			if err := os.Remove(filepath.Join(x.pool, id+".active.json")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(x.pool, id+".active.json"), append([]byte(" "), raw...), 0600); err != nil {
				t.Fatal(err)
			}
		case 6:
			x.claims[id], x.owner[id] = poolBase(c), ownerA
			for _, phase := range []string{".intent.json", ".released.json"} {
				if err := writeExclusive(x.pool, id+phase, poolBase(c)); err != nil {
					t.Fatal(err)
				}
			}
		case 7:
			x.alloc(t, ownerA, c, true)
			x.tombstone(t, ownerA, id)
			for _, phase := range []string{".intent.json", ".active.json"} {
				if err := os.Remove(filepath.Join(x.pool, id+phase)); err != nil {
					t.Fatal(err)
				}
			}
		case 8:
			x.claims[id], x.owner[id] = c, ownerA
			x.tombstone(t, ownerA, id)
		default:
			x.alloc(t, ownerA, c, true)
		}
	}
	// b04: an old plain allocation of B, whose tombstone directory the
	// prune creates.
	b04 := tenantID("b", 4)
	x.route(t, ownerB, b04)
	x.stop(t, ownerB, b04, at(5).Add(time.Hour))
	x.alloc(t, ownerB, tenantClaim(b04, next(), at(5), false), true)
	for i := 2; i <= 3; i++ {
		id := tenantID("b", i)
		x.route(t, ownerB, id)
		x.stop(t, ownerB, id, at(5).Add(time.Hour))
		x.alloc(t, ownerB, tenantClaim(id, next(), x.now.Add(-26*time.Hour).Add(time.Duration(i)*time.Minute), false), true)
	}
	if err := os.Mkdir(filepath.Join(x.f.dir, ownerD, "persistent-checkpoints"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(x.f.dir, ownerD, "persistent-checkpoints", "x.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"da", "db", "dc"} {
		id := tenantID(name, 0)
		x.route(t, ownerD, id)
		x.alloc(t, ownerD, tenantClaim(id, next(), at(2+i), false), true)
	}
	d1 := tenantID("d", 1)
	x.route(t, ownerD, d1)
	x.alloc(t, ownerD, tenantClaim(d1, 30, at(40), false), false)
	q := tenantID("e", 1)
	qc := tenantClaim(q, next(), at(3), false)
	qc.Namespace = "ac-qualification-" + q
	x.alloc(t, "", qc, true)
	c := &tenantPruneCase{x: x, victims: []string{b04, tenantID("a", 0), tenantID("a", 1), tenantID("a", 2), tenantID("a", 7)}, initial: map[string][]string{}}
	victim := map[string]bool{}
	for _, id := range c.victims {
		victim[id] = true
	}
	for _, name := range x.listing(t) {
		base := filepath.Base(name)
		id := base[:32]
		if strings.HasPrefix(name, "persistent-network/") {
			c.initial[id] = append(c.initial[id], base[32:])
			if victim[id] {
				continue
			}
		}
		c.want = append(c.want, name)
	}
	for _, id := range c.victims {
		if id == tenantID("a", 7) {
			continue
		}
		c.want = append(c.want, x.owner[id]+"/"+tenantNetworkReleasedFamily+"/"+id+".json")
	}
	sort.Strings(c.want)
	return c
}

func (c *tenantPruneCase) prune(ctx context.Context) (tenantNetworkPruneResult, error) {
	c.x.f.mu.Lock()
	defer c.x.f.mu.Unlock()
	return c.x.f.pruneTenantNetworkHistoryLocked(ctx)
}

// tenantStateValid is the readers' acceptance condition (design §3.2) for
// one allocation: T0 (the original set, no tombstone), T1-T3 (a tombstone
// with the released record and any subset of the others) or T4 (a
// tombstone alone).
func tenantStateValid(pool, tomb []string, id string, original []string) string {
	p := historySuffixes(pool, id)
	tombstoned := false
	for _, name := range tomb {
		tombstoned = tombstoned || name == id+".json"
	}
	if !tombstoned {
		if fmt.Sprint(p) != fmt.Sprint(original) {
			return fmt.Sprintf("%s: pool %v without tombstone (was %v)", id, p, original)
		}
		return ""
	}
	if len(p) == 0 {
		return ""
	}
	released := false
	have := map[string]bool{}
	for _, s := range original {
		have[s] = true
	}
	for _, s := range p {
		released = released || s == ".released.json"
		if !have[s] {
			return fmt.Sprintf("%s: pool record %s appeared", id, s)
		}
	}
	if !released {
		return fmt.Sprintf("%s: tombstone with pool %v and no released record", id, p)
	}
	return ""
}

// hjTenantNetworkPrune is the matrix row: every kept record is payload, the
// prune must converge on replay, and every state a power cut, I/O error or
// death leaves is a T0-T4 state for each victim.
func hjTenantNetworkPrune(t *testing.T) (*hjFixture, tenantNetworkCrashInput) {
	t.Helper()
	c := newTenantPruneCase(t)
	x := c.x
	digest := retentionDigest(c.want)
	victim := map[string]bool{}
	for _, id := range c.victims {
		victim[id] = true
	}
	var payload []string
	for _, name := range x.listing(t) {
		if strings.HasPrefix(name, "persistent-network/") && victim[filepath.Base(name)[:32]] {
			continue
		}
		if strings.HasPrefix(name, "persistent-network/") {
			payload = append(payload, filepath.Join(x.root, name))
		} else {
			payload = append(payload, filepath.Join(x.f.dir, name))
		}
	}
	ctx := context.Background()
	in := tenantNetworkCrashInput{Profile: x.f.p, Directory: x.f.dir, Limits: x.f.limits, Now: x.now}
	fx := &hjFixture{
		roots:   []string{x.root},
		payload: payload,
		attempt: func(bool) (string, error) {
			restore := tenantNetworkClock
			tenantNetworkClock = func() time.Time { return x.now }
			defer func() { tenantNetworkClock = restore }()
			if _, err := c.prune(ctx); err != nil {
				return "", err
			}
			if got := x.listing(t); retentionDigest(got) != digest {
				return "", fmt.Errorf("prune left %v", got)
			}
			return digest, nil
		},
		lookup: func() (string, bool, error) {
			dirs := []string{x.pool}
			for _, id := range c.victims {
				dirs = append(dirs, x.tombstoneDir(x.owner[id]), filepath.Join(x.f.dir, x.owner[id]))
			}
			for _, dir := range dirs {
				if err := syncDir(dir); err != nil && !os.IsNotExist(err) {
					return "", false, err
				}
			}
			if retentionDigest(x.listing(t)) != digest {
				return "", false, nil
			}
			return digest, true, nil
		},
		refused: func(error) bool { return false },
		state: func(list func(string) []string) string {
			pool := list(x.pool)
			for _, id := range c.victims {
				if v := tenantStateValid(pool, list(x.tombstoneDir(x.owner[id])), id, c.initial[id]); v != "" {
					return v
				}
			}
			return ""
		},
	}
	return fx, in
}

// tenantNetworkCrashInput is the tenant prune death child's input.
type tenantNetworkCrashInput struct {
	Profile   Profile     `json:"profile"`
	Directory string      `json:"directory"`
	Limits    FleetLimits `json:"limits"`
	Now       time.Time   `json:"now"`
}

func TestTenantNetworkPruneCrashChild(t *testing.T) {
	path := os.Getenv("SHAPEBOX_TENANT_NETWORK_PRUNE_CRASH")
	if path == "" {
		t.Skip("subprocess-only child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in tenantNetworkCrashInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	tenantNetworkClock = func() time.Time { return in.Now }
	f := &PersistentFleet{ctx: context.Background(), p: in.Profile, dir: in.Directory, limits: in.Limits, managers: map[string]*PersistentManager{}}
	armJournalDeath(t)
	f.mu.Lock()
	_, err = f.pruneTenantNetworkHistoryLocked(context.Background())
	f.mu.Unlock()
	t.Fatalf("crash boundary not reached: %v", err)
}

func withTenantClock(t *testing.T, now time.Time) {
	t.Helper()
	restore := tenantNetworkClock
	tenantNetworkClock = func() time.Time { return now }
	t.Cleanup(func() { tenantNetworkClock = restore })
}

// The prune removes exactly the dead allocations, relocates each released
// record byte for byte, keeps every other allocation for its reason, and a
// second prune changes nothing.
func TestTenantNetworkPruneRelocatesThenRemovesDeadAllocations(t *testing.T) {
	c := newTenantPruneCase(t)
	x := c.x
	withTenantClock(t, x.now)
	released := map[string][]byte{}
	for _, id := range c.victims {
		raw, err := os.ReadFile(filepath.Join(x.pool, id+".released.json"))
		if err != nil {
			t.Fatal(err)
		}
		released[id] = raw
	}
	before := len(historyNames(t, x.pool))
	result, err := c.prune(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := x.listing(t); fmt.Sprint(got) != fmt.Sprint(c.want) {
		t.Fatalf("listing\n got %v\nwant %v", got, c.want)
	}
	unlinked := before - len(historyNames(t, x.pool))
	if result.Unlinked != unlinked {
		t.Fatalf("unlinked %d, pool lost %d", result.Unlinked, unlinked)
	}
	for _, id := range c.victims {
		raw, err := os.ReadFile(filepath.Join(x.tombstoneDir(x.owner[id]), id+".json"))
		if err != nil || !bytes.Equal(raw, released[id]) {
			t.Fatalf("%s: tombstone is not the released bytes: %v", id, err)
		}
		st, err := os.Stat(filepath.Join(x.tombstoneDir(x.owner[id]), id+".json"))
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("tombstone mode", err)
		}
		if pruned, err := tenantNetworkTombstoned(x.root, id); err != nil || !pruned {
			t.Fatalf("%s: setup guard does not see the tombstone: %v %v", id, pruned, err)
		}
		// Setup itself refuses the ID at its guard, before any kernel call.
		n, err := NewPersistentNetwork(x.root, id, "ac-persistent-"+id)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		n.net.executor = func(context.Context, string, string, ...string) ([]byte, error) {
			calls++
			return nil, errors.New("no kernel in this test")
		}
		if err = n.Setup(context.Background(), 1000); !errors.Is(err, ErrRecoveryRequired) || !strings.Contains(err.Error(), "pruned-allocation") || calls != 0 {
			t.Fatalf("%s: setup of a pruned allocation: %v (%d kernel calls)", id, err, calls)
		}
	}
	o := result.Occupancy
	want := TenantNetworkKept{Newest: 16 + 2, Restore: 1, Recent: 1, NoTerminal: 1, ByteMismatch: 1, BaseShaped: 1, OwnerFenced: 1}
	if !o.Observed || o.Removed != len(c.victims) || o.Limit != persistentNetworkRecords || o.Kept != want {
		t.Fatalf("occupancy %+v, want kept %+v", o, want)
	}
	entries, err := readPool(x.root)
	if err != nil || o.Allocations != len(entries) {
		t.Fatalf("occupancy allocations %d, pool %d: %v", o.Allocations, len(entries), err)
	}
	again, err := c.prune(context.Background())
	if err != nil || again.Unlinked != 0 || again.Occupancy.Removed != 0 {
		t.Fatalf("second prune changed the pool: %+v %v", again, err)
	}
	if got := x.listing(t); fmt.Sprint(got) != fmt.Sprint(c.want) {
		t.Fatalf("second prune changed the listing: %v", got)
	}
}

// Each D gate and keep rule, dropped alone, would make the prune remove an
// allocation it must keep: the selection is checked against every one.
func TestTenantNetworkPruneRefusesEachMissingEvidence(t *testing.T) {
	cases := map[string]struct {
		setup func(t *testing.T, c *tenantPruneCase)
		err   error // the prune's reported error (nil: completed)
	}{
		// D6: the reboot recovery fence holds the root.
		"recovery_fence": {func(t *testing.T, c *tenantPruneCase) {
			c.x.f.p.recoveryStateDirectory = "/nonexistent"
		}, ErrInvalid},
		// D4, fleet level.
		"session_in_flight": {func(t *testing.T, c *tenantPruneCase) {
			c.x.f.ordinaryCleanupSessions = map[string]*ordinaryResumeCleanupSession{"x": nil}
		}, errQualificationPruneDeferred},
		// The owner workspace lock is held by another process.
		"owner_lock": {func(t *testing.T, c *tenantPruneCase) {
			lock, err := persistentProfileLock(c.x.ownerProfile(c.x.owner[c.victims[1]]))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { lock.Close() })
		}, errTenantNetworkOwnerBusy},
		// D4, owner level: restart ownership.
		"restart_record": {func(t *testing.T, c *tenantPruneCase) {
			dir := filepath.Join(c.x.f.dir, c.x.owner[c.victims[1]], "persistent-restarts")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "x"), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}, nil},
		// An unfinished operation fails the owner's history.
		"unfinished_operation": {func(t *testing.T, c *tenantPruneCase) {
			id := c.victims[1]
			if err := os.Remove(filepath.Join(c.x.f.dir, c.x.owner[id], "persistent", id+".stopped.json")); err != nil {
				t.Fatal(err)
			}
		}, ErrRecoveryRequired},
		// An open ordinary stopped recovery (the unpinned R12 path).
		"open_recovery": {func(t *testing.T, c *tenantPruneCase) {
			id := c.victims[1]
			dir := filepath.Join(c.x.f.dir, c.x.owner[id], "persistent-recovery")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, id+".intent.json"), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
		}, nil},
		// D5: an unreleased allocation shares a victim's link prefix.
		"link_reuse": {func(t *testing.T, c *tenantPruneCase) {
			id := c.victims[1]
			reuse := id[:10] + strings.Repeat("9", 22)
			c.x.route(t, c.x.owner[id], reuse)
			c.x.alloc(t, c.x.owner[id], tenantClaim(reuse, 31, c.x.now, false), false)
		}, nil},
		// D2: no route.
		"no_route": {func(t *testing.T, c *tenantPruneCase) {
			id := c.victims[1]
			if err := os.Remove(filepath.Join(c.x.f.dir, id+".json")); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(c.x.f.dir, c.x.owner[id], "persistent", id+".stopped.json")); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(c.x.f.dir, c.x.owner[id], "persistent", id+".intent.json")); err != nil {
				t.Fatal(err)
			}
		}, nil},
		// D3: the stop is for another command.
		"foreign_command": {func(t *testing.T, c *tenantPruneCase) {
			id := c.victims[1]
			path := filepath.Join(c.x.f.dir, c.x.owner[id], "persistent", id+".stopped.json")
			raw, _ := os.ReadFile(path)
			var s PersistentStatus
			_ = json.Unmarshal(raw, &s)
			s.CommandSHA256 = strings.Repeat("f", 64)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(c.x.f.dir, c.x.owner[id], "persistent", id+".intent.json")); err != nil {
				t.Fatal(err)
			}
			i := s
			i.State, i.StoppedAt, i.Evidence.CleanupVerified = "starting", nil, false
			if err := writeExclusive(filepath.Dir(path), id+".intent.json", i); err != nil {
				t.Fatal(err)
			}
			if err := writeExclusive(filepath.Dir(path), id+".stopped.json", s); err != nil {
				t.Fatal(err)
			}
		}, nil},
		// A held manager mutex (suspend, capture or restore in progress).
		"manager_busy": {func(t *testing.T, c *tenantPruneCase) {
			owner := c.x.owner[c.victims[1]]
			m := &PersistentManager{ctx: context.Background(), p: c.x.ownerProfile(owner)}
			m.mu.Lock()
			c.x.f.managers[owner] = m
		}, errTenantNetworkOwnerBusy},
		// D6 for an owner whose live session holds its workspace lock (so
		// persistentProfileLock, which also applies the fence, is never
		// called for it): the prune-level fence check alone keeps it.
		"recovery_fence_live_owner": {func(t *testing.T, c *tenantPruneCase) {
			tenantLiveOwner(t, c.x, c.x.owner[c.victims[1]])
			c.x.f.p.recoveryStateDirectory = "/nonexistent"
		}, ErrInvalid},
		// D4: a guest exec of the owner is still running.
		"guest_exec_pending": {func(t *testing.T, c *tenantPruneCase) {
			owner := c.x.owner[c.victims[1]]
			m := &PersistentManager{ctx: context.Background(), p: c.x.ownerProfile(owner)}
			m.execActive = &guestExecActivity{done: make(chan struct{})}
			c.x.f.managers[owner] = m
		}, nil},
		// A closed manager (Close in progress) is skipped like a busy one.
		"manager_closed": {func(t *testing.T, c *tenantPruneCase) {
			owner := c.x.owner[c.victims[1]]
			c.x.f.managers[owner] = &PersistentManager{ctx: context.Background(), p: c.x.ownerProfile(owner), closed: true}
		}, errTenantNetworkOwnerBusy},
		// D4: an owner checkpoint activity.
		"checkpoint_activity": {func(t *testing.T, c *tenantPruneCase) {
			c.x.f.checkpointActivities = map[string]*fleetCheckpointActivity{c.x.owner[c.victims[1]]: {}}
		}, nil},
		// D4: a paired snapshot of the owner's disks that is not ready yet
		// (the rule snapshotOwnerPending applies).
		"snapshot_pending": {func(t *testing.T, c *tenantPruneCase) {
			r := snapshotTestRecord()
			r.Command.DiskOwnerOperationID = c.x.owner[c.victims[1]]
			r.Manifest.Command = r.Command
			if !r.valid() {
				t.Fatal("snapshot fixture")
			}
			dir := filepath.Join(c.x.root, "paired-snapshots")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := writeExclusive(dir, r.Command.SnapshotID+".intent.json", r); err != nil {
				t.Fatal(err)
			}
		}, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := newTenantPruneCase(t)
			withTenantClock(t, c.x.now)
			tc.setup(t, c)
			guarded := c.victims[1]
			_, err := c.prune(context.Background())
			if (tc.err == nil) != (err == nil) || (tc.err != nil && !errors.Is(err, tc.err)) {
				t.Fatalf("prune error %v, want %v", err, tc.err)
			}
			if names := historySuffixes(historyNames(t, c.x.pool), guarded); fmt.Sprint(names) != fmt.Sprint(c.initial[guarded]) {
				t.Fatalf("%s pruned without its evidence: pool %v", guarded, names)
			}
			if _, err := os.Lstat(filepath.Join(c.x.tombstoneDir(c.x.owner[guarded]), guarded+".json")); !os.IsNotExist(err) {
				t.Fatal("tombstone written without evidence", err)
			}
		})
	}
}

// D2's network mode: a released ac-persistent allocation whose route is not
// restricted (an isolated owner has no allocation, so this is damage) is
// kept as no_route, even when its owner's history holds an old cleaned stop
// of it and the owner has newer allocations that the keep rules hold back.
func TestTenantNetworkPruneKeepsAllocationsOfIsolatedRoutes(t *testing.T) {
	c := newTenantPruneCase(t)
	x := c.x
	withTenantClock(t, x.now)
	owner := tenantID("c", 999)
	uid := x.f.limits.UIDBase + uint32(len(x.uids))
	x.uids[owner] = uid
	if err := os.Mkdir(filepath.Join(x.f.dir, owner), 0700); err != nil {
		t.Fatal(err)
	}
	ids := []string{owner, tenantID("c", 0), tenantID("c", 1), tenantID("c", 2)}
	for _, id := range ids {
		v := fleetEntry{Version: 1, Owner: owner, OperationID: id, CommandSHA256: strings.Repeat("c", 64), NetworkMode: "isolated_no_nic", ProfileSHA256: profileHash(x.f.p), RuntimeUID: uid, RuntimeGID: x.f.limits.GIDBase + (uid - x.f.limits.UIDBase)}
		if err := writeExclusive(x.f.dir, id+".json", v); err != nil {
			t.Fatal(err)
		}
	}
	p := x.ownerProfile(owner)
	dir := filepath.Join(p.Workspace, "persistent")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	old := x.now.Add(-30 * 24 * time.Hour)
	for i, id := range ids {
		at := old.Add(time.Duration(i) * time.Hour)
		s := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: id, CommandSHA256: strings.Repeat("c", 64), ProfileSHA256: profileHash(p), State: "starting", NetworkMode: "isolated_no_nic", StartedAt: at.Add(-time.Minute)}
		if err := writeExclusive(dir, id+".intent.json", s); err != nil {
			t.Fatal(err)
		}
		s.State, s.StoppedAt = "stopped", &at
		s.Evidence.CleanupVerified = true
		if err := writeExclusive(dir, id+".stopped.json", s); err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			// c0 is the oldest; c1 and c2 are the owner's two newest.
			x.alloc(t, owner, tenantClaim(id, i, at, false), true)
		}
	}
	guarded := ids[1]
	before := historySuffixes(historyNames(t, x.pool), guarded)
	result, err := c.prune(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := historySuffixes(historyNames(t, x.pool), guarded); fmt.Sprint(got) != fmt.Sprint(before) {
		t.Fatalf("allocation of an isolated route pruned: pool %v", got)
	}
	if _, err := os.Lstat(filepath.Join(x.tombstoneDir(owner), guarded+".json")); !os.IsNotExist(err) {
		t.Fatal("tombstone written for an isolated route", err)
	}
	if result.Occupancy.Kept.NoRoute != 3 {
		t.Fatalf("kept %+v, want 3 no_route", result.Occupancy.Kept)
	}
}

// A live session's owner is pruned under the session's own workspace lock;
// the live allocation is never a victim.
func TestTenantNetworkPruneLiveOwnerKeepsItsSession(t *testing.T) {
	c := newTenantPruneCase(t)
	x := c.x
	withTenantClock(t, x.now)
	live := tenantLiveOwner(t, x, x.owner[c.victims[1]])
	if _, err := c.prune(context.Background()); err != nil {
		t.Fatal(err)
	}
	if names := historySuffixes(historyNames(t, x.pool), live); fmt.Sprint(names) != "[.active.json .intent.json]" {
		t.Fatal("live allocation touched", names)
	}
	if names := historySuffixes(historyNames(t, x.pool), c.victims[1]); len(names) != 0 {
		t.Fatal("live owner's dead allocation kept", names)
	}
}

// tenantLiveOwner gives owner a live session (its manager holds the
// workspace lock in this process) running a new restricted operation with an
// unreleased allocation, and returns that operation.
func tenantLiveOwner(t *testing.T, x *tenantFixture, owner string) string {
	t.Helper()
	p := x.ownerProfile(owner)
	live := tenantID("f", 500)
	x.route(t, owner, live)
	status := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: live, CommandSHA256: strings.Repeat("c", 64), ProfileSHA256: profileHash(p), State: "starting", NetworkMode: "restricted_ipv4_egress", StartedAt: x.now.Add(-time.Minute)}
	if err := writeExclusive(filepath.Join(p.Workspace, "persistent"), live+".intent.json", status); err != nil {
		t.Fatal(err)
	}
	x.alloc(t, owner, tenantClaim(live, 29, x.now, false), false)
	lock, err := persistentProfileLock(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lock.Close() })
	x.f.managers[owner] = &PersistentManager{ctx: context.Background(), p: p, session: tenantLiveBackend{}, active: status, lock: lock}
	return live
}

type tenantLiveBackend struct{}

func (tenantLiveBackend) Inspect(context.Context) (Evidence, error) { return Evidence{}, nil }
func (tenantLiveBackend) Stop() error                               { return nil }

// A partial set without a tombstone, or a tombstone that differs from the
// released record, fails the owner with every file in place.
func TestTenantNetworkPruneRefusesImpossibleStates(t *testing.T) {
	for _, mode := range []string{"partial_without_tombstone", "tombstone_differs", "foreign_tombstone", "other_owner_tombstone"} {
		t.Run(mode, func(t *testing.T) {
			c := newTenantPruneCase(t)
			x := c.x
			withTenantClock(t, x.now)
			id := c.victims[1]
			owner := x.owner[id]
			switch mode {
			case "partial_without_tombstone":
				if err := os.Remove(filepath.Join(x.pool, id+".intent.json")); err != nil {
					t.Fatal(err)
				}
			case "tombstone_differs":
				changed := x.claims[id]
				changed.HostIfIndex++
				x.claims[id] = changed
				x.tombstone(t, owner, id)
			case "foreign_tombstone":
				other := tenantID("b", 2)
				x.claims[other] = x.claims[id]
				x.tombstone(t, owner, other)
			case "other_owner_tombstone":
				// A well-formed tombstone of another owner's allocation.
				x.tombstone(t, owner, tenantID("b", 2))
			}
			before := x.listing(t)
			if _, err := c.prune(context.Background()); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("impossible state accepted", err)
			}
			for _, name := range before {
				if strings.HasPrefix(name, owner+"/") || (strings.HasPrefix(name, "persistent-network/") && x.owner[filepath.Base(name)[:32]] == owner) {
					if _, err := os.Lstat(filepath.Join(x.root, name)); err != nil {
						if _, err2 := os.Lstat(filepath.Join(x.f.dir, name)); err2 != nil {
							t.Fatalf("%s removed from a failed owner", name)
						}
					}
				}
			}
		})
	}
}

// A resumed midpoint (a07, T3) still needs D3 to D5, and waits with its
// released record in place when one fails; and a midpoint classified before
// its owner fails (a22, sorted after a07, is a partial set without a
// tombstone) waits with the owner.
func TestTenantNetworkPruneMidpointWaitsForItsEvidence(t *testing.T) {
	for _, mode := range []string{"link_reuse", "open_recovery", "owner_fails_later"} {
		t.Run(mode, func(t *testing.T) {
			c := newTenantPruneCase(t)
			x := c.x
			withTenantClock(t, x.now)
			mid := tenantID("a", 7)
			owner := x.owner[mid]
			var want error
			switch mode {
			case "link_reuse":
				reuse := mid[:10] + strings.Repeat("9", 22)
				x.route(t, owner, reuse)
				x.alloc(t, owner, tenantClaim(reuse, 31, x.now, false), false)
			case "open_recovery":
				dir := filepath.Join(x.f.dir, owner, "persistent-recovery")
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, mid+".intent.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "owner_fails_later":
				if err := os.Remove(filepath.Join(x.pool, tenantID("a", 22)+".intent.json")); err != nil {
					t.Fatal(err)
				}
				want = ErrRecoveryRequired
			}
			_, err := c.prune(context.Background())
			if (want == nil) != (err == nil) || (want != nil && !errors.Is(err, want)) {
				t.Fatalf("prune error %v, want %v", err, want)
			}
			if names := historySuffixes(historyNames(t, x.pool), mid); fmt.Sprint(names) != fmt.Sprint(c.initial[mid]) {
				t.Fatalf("midpoint resumed without its evidence: pool %v", names)
			}
		})
	}
}

// Cancellation before the first tombstone leaves everything in place.
func TestTenantNetworkPruneHonoursCancellationBeforeTheFirstWrite(t *testing.T) {
	c := newTenantPruneCase(t)
	withTenantClock(t, c.x.now)
	before := c.x.listing(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.prune(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if got := c.x.listing(t); fmt.Sprint(got) != fmt.Sprint(before) {
		t.Fatal("cancelled prune changed the pool")
	}
}

// tenantStateFixture is one allocation in a chosen T0-T4 state, with its
// prepared ownership binding.
type tenantStateFixture struct {
	x        *tenantFixture
	id       string
	owner    string
	prepared PersistentOwnership
	present  []string
}

func newTenantStateFixture(t *testing.T, restore bool, present []string, tombstoned bool) *tenantStateFixture {
	t.Helper()
	x := newTenantFixture(t)
	owner, id := tenantID("a", 999), tenantID("a", 1)
	x.route(t, owner, owner)
	x.route(t, owner, id)
	at := x.now.Add(-48 * time.Hour)
	p := PersistentOwnership{OperationID: id, NetworkMode: "restricted_ipv4_egress", BootID: "old-boot", Helper: ProcessIdentity{2000000100, 1000}, PreparedAtUTC: at.Add(time.Second)}
	c := tenantClaim(id, 1, at, restore)
	c.Owner = recoveryOwner(p)
	if restore {
		p.Namespace = ObjectIdentity{Device: c.NamespaceDevice, Inode: c.NamespaceInode}
	}
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	p.NetworkClaimSHA256 = hex.EncodeToString(sum[:])
	x.alloc(t, owner, c, true)
	if tombstoned {
		x.tombstone(t, owner, id)
	}
	keep := map[string]bool{}
	for _, s := range present {
		keep[s] = true
	}
	for _, s := range tenantPhases(restore) {
		if !keep[s] {
			if err := os.Remove(filepath.Join(x.pool, id+s)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return &tenantStateFixture{x: x, id: id, owner: owner, prepared: p, present: present}
}

// snapshot is the reboot inventory's capture of the pool and the owner's
// tombstones (root-owned 0600 records, as the helper writes them).
func (s *tenantStateFixture) snapshot(t *testing.T) *recoveryInventorySnapshot {
	t.Helper()
	snap := &recoveryInventorySnapshot{files: map[string]*recoveryInventoryFile{}, dirs: map[string]RecoveryRootComponent{"persistent-network": {UID: 0, GID: 0, Mode: 0700}}}
	add := func(name, path string) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(raw)
		snap.files[name] = &recoveryInventoryFile{raw: raw, node: RecoveryGraphNode{UID: 0, GID: 0, Mode: 0600, Size: int64(len(raw)), ContentSHA256: hex.EncodeToString(h[:])}}
	}
	for _, name := range historyNames(t, s.x.pool) {
		add("persistent-network/"+name, filepath.Join(s.x.pool, name))
	}
	if names, err := os.ReadDir(s.x.tombstoneDir(s.owner)); err == nil {
		snap.dirs["fleet/"+s.owner+"/"+tenantNetworkReleasedFamily] = RecoveryRootComponent{UID: 0, Mode: 0700}
		for _, e := range names {
			add(tenantNetworkTombstonePath(s.owner, e.Name()[:32]), filepath.Join(s.x.tombstoneDir(s.owner), e.Name()))
		}
	}
	return snap
}

// Every reader accepts every state the prune can leave (design §3.4): the
// pool reader and drain verifier, the reboot inventory (with the same
// prepared binding), recovery's claim resolution, and Setup's guard; and
// the next prune converges to T4 with exactly the remaining unlinks.
func TestTenantNetworkPruneReadersAcceptEveryState(t *testing.T) {
	// Only active-shaped sets are ever pruned (restores are kept in phase 1).
	for _, restore := range []bool{false} {
		full := tenantPhases(restore)
		var early []string
		for _, s := range full {
			if s != ".released.json" {
				early = append(early, s)
			}
		}
		type state struct {
			name       string
			present    []string
			tombstoned bool
		}
		states := []state{{"T0", full, false}, {"T1", full, true}}
		for mask := 0; mask < 1<<len(early); mask++ {
			present := []string{".released.json"}
			for i, s := range early {
				if mask&(1<<i) != 0 {
					present = append(present, s)
				}
			}
			if len(present) == len(full) {
				continue
			}
			sort.Strings(present)
			states = append(states, state{fmt.Sprintf("T2/%v", present), present, true})
		}
		states = append(states, state{"T4", nil, true})
		for _, st := range states {
			t.Run(fmt.Sprintf("restore=%v/%s", restore, st.name), func(t *testing.T) {
				s := newTenantStateFixture(t, restore, st.present, st.tombstoned)
				x := s.x
				entries, err := readPool(x.root)
				if err != nil {
					t.Fatal("readPool refused", err)
				}
				if e, ok := entries[s.id]; ok != (len(st.present) != 0) || (ok && !e.Released) {
					t.Fatalf("readPool entry %+v present=%v", e, ok)
				}
				if err = VerifyReleasedPersistentNetworkHistory(x.root); err != nil {
					t.Fatal("drain verifier refused", err)
				}
				routes := map[string]RecoveryFleetRoute{s.id: {Owner: s.owner, NetworkMode: "restricted_ipv4_egress"}, s.owner: {Owner: s.owner, NetworkMode: "restricted_ipv4_egress"}}
				snap := s.snapshot(t)
				err = snap.inspectRetainedNetwork(RecoveryOwnerProfile{OwnerOperationID: s.owner}, map[string]PersistentOwnership{s.id: s.prepared}, routes)
				if restore {
					// Acceptance parity: the inventory refuses every staged
					// phase, pooled or tombstoned, before and after a prune.
					if err == nil {
						t.Fatal("inventory accepted a staged claim")
					}
				} else if err != nil {
					t.Fatal("inventory refused", err)
				} else {
					for name, file := range snap.files {
						if !file.used || file.node.Kind != "network" {
							t.Fatalf("%s not bound", name)
						}
					}
				}
				p := x.ownerProfile(s.owner)
				lock, err := poolLock(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				entry, raw, tombstoned, err := recoveryNetworkClaim(p, s.prepared)
				lock.Close()
				sum := sha256.Sum256(raw)
				if err != nil || hex.EncodeToString(sum[:]) != s.prepared.NetworkClaimSHA256 || entry.Staged != restore {
					t.Fatalf("recovery refused the claim: %v", err)
				}
				named := false
				suffix := ".active.json"
				if restore {
					suffix = ".staged.json"
				}
				for _, k := range st.present {
					named = named || k == suffix
				}
				if tombstoned == named || (tombstoned && !entry.Released) {
					t.Fatalf("recovery resolved tombstoned=%v released=%v", tombstoned, entry.Released)
				}
				if pruned, err := tenantNetworkTombstoned(x.root, s.id); err != nil || pruned != st.tombstoned {
					t.Fatalf("setup guard %v %v", pruned, err)
				}
				// Convergence (keep rules apply to complete sets only).
				x.stop(t, s.owner, s.id, x.now.Add(-30*time.Hour))
				withTenantClock(t, x.now)
				x.f.mu.Lock()
				result, err := x.f.pruneTenantNetworkHistoryLocked(context.Background())
				x.f.mu.Unlock()
				if err != nil {
					t.Fatal("replay refused", err)
				}
				wantUnlinks := len(st.present)
				if !st.tombstoned {
					wantUnlinks = 0 // a complete set alone is the node's newest: kept
				}
				if result.Unlinked != wantUnlinks {
					t.Fatalf("unlinked %d, want %d", result.Unlinked, wantUnlinks)
				}
				if st.tombstoned {
					if names := historySuffixes(historyNames(t, x.pool), s.id); len(names) != 0 {
						t.Fatal("did not converge to T4", names)
					}
				}
			})
		}
	}
}

// R22: the qualification history prune reads a tenant midpoint as released
// and never touches it.
func TestQualificationHistoryPruneAcceptsTenantMidpoints(t *testing.T) {
	fx, in := hjQualificationHistoryPrune(t)
	pool := filepath.Join(in.Root, "persistent-network")
	for i, present := range [][]string{{".released.json"}, {".active.json", ".released.json"}} {
		id := tenantID("c", i)
		c := tenantClaim(id, 20+i, in.Now.Add(-90*time.Hour), false)
		for _, s := range present {
			if err := writeExclusive(pool, id+s, c); err != nil {
				t.Fatal(err)
			}
		}
	}
	before := historyNames(t, pool)
	_ = fx
	if _, err := in.prune(context.Background()); err != nil {
		t.Fatal("history prune refused a tenant midpoint", err)
	}
	after := historyNames(t, pool)
	for i := range 2 {
		id := tenantID("c", i)
		if fmt.Sprint(historySuffixes(before, id)) != fmt.Sprint(historySuffixes(after, id)) {
			t.Fatal("history prune touched a tenant midpoint")
		}
	}
	if _, err := readPool(in.Root); err != nil {
		t.Fatal(err)
	}
}

// The drain verifier accepts every pool state a tenant prune can leave
// (design R17).
func TestDrainVerifierAcceptsEveryTenantPrunePoolMidpoint(t *testing.T) {
	for _, restore := range []bool{false} {
		full := tenantPhases(restore)
		for mask := 0; mask < 1<<len(full); mask++ {
			var present []string
			for i, s := range full {
				if mask&(1<<i) != 0 {
					present = append(present, s)
				}
			}
			s := newTenantStateFixture(t, restore, present, true)
			err := VerifyReleasedPersistentNetworkHistory(s.x.root)
			releasedPresent := len(present) == 0
			for _, p := range present {
				releasedPresent = releasedPresent || p == ".released.json"
			}
			// Only sets the prune never leaves (no released record while
			// others remain) are refused.
			if (err == nil) != releasedPresent {
				t.Fatalf("restore=%v %v: %v", restore, present, err)
			}
		}
	}
}

// A midpoint whose pool released record differs from the tombstone, while
// the tombstone still matches the prepared binding, is refused by the
// inventory and by recovery (the two must never disagree on the claim).
func TestTenantNetworkMidpointPoolTombstoneDisagreementRefuses(t *testing.T) {
	for _, present := range [][]string{{".released.json"}, {".intent.json", ".released.json"}} {
		s := newTenantStateFixture(t, false, present, true)
		x := s.x
		changed := x.claims[s.id]
		changed.CreatedAt = changed.CreatedAt.Add(-time.Second)
		if err := os.Remove(filepath.Join(x.pool, s.id+".released.json")); err != nil {
			t.Fatal(err)
		}
		if err := writeExclusive(x.pool, s.id+".released.json", changed); err != nil {
			t.Fatal(err)
		}
		if len(present) == 2 {
			if err := os.Remove(filepath.Join(x.pool, s.id+".intent.json")); err != nil {
				t.Fatal(err)
			}
			if err := writeExclusive(x.pool, s.id+".intent.json", poolBase(changed)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := readPool(x.root); err != nil {
			t.Fatal("pool reader refused a released midpoint", err)
		}
		routes := map[string]RecoveryFleetRoute{s.id: {Owner: s.owner, NetworkMode: "restricted_ipv4_egress"}, s.owner: {Owner: s.owner, NetworkMode: "restricted_ipv4_egress"}}
		if err := s.snapshot(t).inspectRetainedNetwork(RecoveryOwnerProfile{OwnerOperationID: s.owner}, map[string]PersistentOwnership{s.id: s.prepared}, routes); err == nil {
			t.Fatalf("%v: inventory accepted a pool record that differs from its tombstone", present)
		}
		lock, err := poolLock(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, err = recoveryNetworkClaim(x.ownerProfile(s.owner), s.prepared)
		lock.Close()
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("%v: recovery accepted a pool record that differs from its tombstone: %v", present, err)
		}
		x.f.mu.Lock()
		_, err = x.f.pruneTenantNetworkHistoryLocked(context.Background())
		x.f.mu.Unlock()
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("%v: prune resumed a midpoint that differs from its tombstone: %v", present, err)
		}
	}
}

// Phase 1 never prunes a restore: its released stage-shaped set is read by
// the ordinary rules exactly as before (never as a midpoint), stays in the
// pool however old its stop, and a partial stage-shaped set is still
// refused by the pool reader (the service-install drain verifier's
// invariant).
func TestTenantNetworkPruneKeepsRestoreAllocations(t *testing.T) {
	for _, present := range [][]string{
		{".intent.json", ".released.json", ".staged.json"},
		{".activation-intent.json", ".intent.json", ".released.json", ".staged.json"},
		tenantPhases(true),
	} {
		s := newTenantStateFixture(t, true, present, false)
		x := s.x
		entries, err := readPool(x.root)
		if err != nil {
			t.Fatal(err)
		}
		e := entries[s.id]
		active := false
		for _, k := range present {
			active = active || k == ".active.json"
		}
		if !e.Released || !e.Staged || e.Active != active {
			t.Fatalf("%v read as %+v", present, e)
		}
		x.stop(t, s.owner, s.id, x.now.Add(-30*24*time.Hour))
		// Enough newer allocations that the restore is not the node's newest.
		for i := 0; i < tenantNetworkRetainNode+tenantNetworkRetainOwner; i++ {
			id := tenantID("b", i+10)
			x.route(t, s.owner, id)
			x.alloc(t, s.owner, tenantClaim(id, 2, x.now.Add(-time.Duration(i)*time.Minute), false), true)
		}
		withTenantClock(t, x.now)
		x.f.mu.Lock()
		result, err := x.f.pruneTenantNetworkHistoryLocked(context.Background())
		x.f.mu.Unlock()
		if err != nil || result.Occupancy.Kept.Restore != 1 {
			t.Fatalf("restore not kept: %+v %v", result.Occupancy.Kept, err)
		}
		if got := historySuffixes(historyNames(t, x.pool), s.id); fmt.Sprint(got) != fmt.Sprint(present) {
			t.Fatalf("restore records changed: %v", got)
		}
	}
	// Stage-shaped sets that look like an active-shaped midpoint (no staged
	// record) are refused as well: poolRetiring accepts the active shape only.
	for _, partial := range [][]string{{".released.json", ".staged.json"}, {".active.json", ".intent.json", ".released.json", ".staged.json"}, {".released.json"}, {".intent.json", ".released.json"}, {".active.json", ".released.json"}} {
		s := newTenantStateFixture(t, true, partial, false)
		if _, err := readPool(s.x.root); err == nil {
			t.Fatalf("partial restore set %v accepted", partial)
		}
	}
}

// The release order (design §3.1), seen at the durable seam: each new
// tombstone's data is fsynced before its link; every victim owner's
// tombstone directory, and its name in the owner workspace, is fsynced after
// every link and before any pool unlink; every pre-release record is
// unlinked, then the pool directory fsynced, before any released record is
// unlinked; and the prune ends with the released step's pool barrier. A
// prune that unlinked the released record first, or skipped a barrier, would
// leave a state only a crash reveals (the matrices), but its order is
// visible here. Labels are matched exactly: "tenant-network-tombstone" (the
// tombstone directory barrier) is a prefix of the workspace barrier's label.
func TestTenantNetworkPruneReleaseOrderIsDurable(t *testing.T) {
	c := newTenantPruneCase(t)
	withTenantClock(t, c.x.now)
	var ops []durableOp
	durableHook = func(op durableOp) error {
		if op.Done {
			ops = append(ops, op)
		}
		return nil
	}
	t.Cleanup(func() { durableHook = nil })
	_, err := c.prune(context.Background())
	durableHook = nil
	if err != nil {
		t.Fatal(err)
	}
	match := func(kind, label string, prefix bool) func(durableOp) bool {
		return func(op durableOp) bool {
			return op.Kind == kind && (op.Label == label || (prefix && strings.HasPrefix(op.Label, label)))
		}
	}
	var at = func(m func(durableOp) bool) []int {
		var out []int
		for i, op := range ops {
			if m(op) {
				out = append(out, i)
			}
		}
		return out
	}
	links := at(match("link", "tenant-network-tombstone:", true))
	tombBarriers := at(match("dirfsync", "tenant-network-tombstone", false))
	wsBarriers := at(match("dirfsync", "tenant-network-tombstone-dir", false))
	early := at(match("unlink", "tenant-network-pool:", true))
	poolBarriers := at(match("dirfsync", "tenant-network-pool", false))
	released := at(match("unlink", "tenant-network-released:", true))
	releasedBarriers := at(match("dirfsync", "tenant-network-released", false))
	// b04, a00..a02 get new tombstones; a07's (a T3 midpoint) exists.
	if len(links) != len(c.victims)-1 {
		t.Fatalf("%d tombstone links, want %d: %v", len(links), len(c.victims)-1, ops)
	}
	for _, i := range links {
		synced := false
		for _, j := range at(match("fsync", ops[i].Label, false)) {
			synced = synced || j < i
		}
		if !synced {
			t.Fatalf("%s linked before its data fsync", ops[i].Label)
		}
	}
	owners := map[string]bool{}
	for _, id := range c.victims {
		owners[c.x.owner[id]] = true
	}
	if len(tombBarriers) != len(owners) || len(early) == 0 || len(released) != len(c.victims) || len(poolBarriers) != 1 || len(releasedBarriers) != 1 {
		t.Fatalf("barriers tomb %v ws %v early %v pool %v released %v/%v: %v", tombBarriers, wsBarriers, early, poolBarriers, released, releasedBarriers, ops)
	}
	lastLink, firstEarly, lastEarly := links[len(links)-1], early[0], early[len(early)-1]
	between := func(idx []int) int {
		n := 0
		for _, i := range idx {
			if i > lastLink && i < firstEarly {
				n++
			}
		}
		return n
	}
	// Step 1's barrier: each victim owner's tombstone directory and its
	// workspace, after every link and before any pool record goes (B's
	// directory, created by this prune, also had its name fsynced at mkdir).
	if between(tombBarriers) != len(owners) || between(wsBarriers) != len(owners) {
		t.Fatalf("step 1 barriers: tomb %v ws %v, links end %d, pool unlinks start %d", tombBarriers, wsBarriers, lastLink, firstEarly)
	}
	if poolBarriers[0] < lastEarly || poolBarriers[0] > released[0] {
		t.Fatal("a released record unlinked before the earlier records' barrier")
	}
	if releasedBarriers[0] != len(ops)-1 || releasedBarriers[0] < released[len(released)-1] {
		t.Fatal("the released step has no closing barrier")
	}
	for _, i := range released {
		if !strings.HasSuffix(ops[i].Label, ".released.json") {
			t.Fatalf("%s in the released step", ops[i].Label)
		}
	}
	for _, i := range early {
		if strings.HasSuffix(ops[i].Label, ".released.json") {
			t.Fatalf("%s unlinked with the earlier records", ops[i].Label)
		}
	}
}

// The tombstone's prepared binding (R13): a T3 or T4 tombstone whose claim
// was created after the prepared ownership refuses the inventory, exactly as
// the pool's active record does (the hash alone is not the binding).
func TestTenantNetworkTombstoneBindsPreparedTime(t *testing.T) {
	for _, present := range [][]string{nil, {".released.json"}} {
		s := newTenantStateFixture(t, false, present, true)
		routes := map[string]RecoveryFleetRoute{s.id: {Owner: s.owner, NetworkMode: "restricted_ipv4_egress"}, s.owner: {Owner: s.owner, NetworkMode: "restricted_ipv4_egress"}}
		owner := RecoveryOwnerProfile{OwnerOperationID: s.owner}
		if err := s.snapshot(t).inspectRetainedNetwork(owner, map[string]PersistentOwnership{s.id: s.prepared}, routes); err != nil {
			t.Fatalf("%v: %v", present, err)
		}
		early := s.prepared
		early.PreparedAtUTC = s.x.claims[s.id].CreatedAt.Add(-time.Second)
		if err := s.snapshot(t).inspectRetainedNetwork(owner, map[string]PersistentOwnership{s.id: early}, routes); err == nil {
			t.Fatalf("%v: tombstone created after its prepared ownership accepted", present)
		}
	}
}

// Recovery reads a tombstone only from the owner's private 0700 directory.
func TestTenantNetworkRecoveryRefusesAnOpenTombstoneDirectory(t *testing.T) {
	s := newTenantStateFixture(t, false, nil, true)
	p := s.x.ownerProfile(s.owner)
	claim := func() error {
		lock, err := poolLock(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		_, _, _, err = recoveryNetworkClaim(p, s.prepared)
		return err
	}
	if err := claim(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.x.tombstoneDir(s.owner), 0750); err != nil {
		t.Fatal(err)
	}
	if err := claim(); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("tombstone in a 0750 directory: %v", err)
	}
}

// Recovery's drain records a pool release only for a pooled claim: for a
// tombstoned one (T3 or T4) the pool is left exactly as it is, so a pruned
// allocation is never recreated (design R11). A pooled released claim is a
// replay, and its record stays as it was.
func TestTenantNetworkRecoveryNeverRecreatesAPrunedAllocation(t *testing.T) {
	for _, present := range [][]string{nil, {".released.json"}, tenantPhases(false)} {
		s := newTenantStateFixture(t, false, present, len(present) != 3)
		p := s.x.ownerProfile(s.owner)
		lock, err := poolLock(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		entry, _, tombstoned, err := recoveryNetworkClaim(p, s.prepared)
		if err != nil {
			lock.Close()
			t.Fatal(err)
		}
		r := &recoveryResources{claim: entry.Claim, tombstoned: tombstoned}
		err = r.recordNetworkReleased(p)
		lock.Close()
		if err != nil {
			t.Fatalf("%v: %v", present, err)
		}
		if got := historySuffixes(historyNames(t, s.x.pool), s.id); fmt.Sprint(got) != fmt.Sprint(present) && !(len(got) == 0 && len(present) == 0) {
			t.Fatalf("%v: drain changed the pool to %v", present, got)
		}
	}
}

// Acceptance parity (R13) and the absent-claim rule: a stage-shaped (restore)
// tombstone is refused by the inventory and by recovery, exactly as staged
// pool phases are; and a restricted prepared ownership with neither a pool
// record nor a tombstone still refuses the inventory ("prepared network
// claim absent").
func TestTenantNetworkInventoryRefusesStagedOrMissingClaims(t *testing.T) {
	for _, mode := range []string{"staged_tombstone", "no_claim"} {
		t.Run(mode, func(t *testing.T) {
			s := newTenantStateFixture(t, mode == "staged_tombstone", nil, mode == "staged_tombstone")
			routes := map[string]RecoveryFleetRoute{s.id: {Owner: s.owner, NetworkMode: "restricted_ipv4_egress"}, s.owner: {Owner: s.owner, NetworkMode: "restricted_ipv4_egress"}}
			if err := s.snapshot(t).inspectRetainedNetwork(RecoveryOwnerProfile{OwnerOperationID: s.owner}, map[string]PersistentOwnership{s.id: s.prepared}, routes); err == nil {
				t.Fatal("inventory accepted the claim")
			}
			lock, err := poolLock(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			_, _, _, err = recoveryNetworkClaim(s.x.ownerProfile(s.owner), s.prepared)
			lock.Close()
			if !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("recovery resolved the claim: %v", err)
			}
		})
	}
}
