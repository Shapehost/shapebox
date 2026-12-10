//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// qualHistoryFixture is a protected root workspace with a lane journal, a
// capture directory and a shared network pool, all written with the
// production writers.
type qualHistoryFixture struct {
	r                   *retentionCaptures
	lane, journal, pool string
}

func newQualHistoryFixture(t *testing.T) *qualHistoryFixture {
	t.Helper()
	r := newRetentionCaptures(t)
	h := &qualHistoryFixture{r: r, lane: filepath.Join(r.root, "qualification")}
	h.journal = filepath.Join(h.lane, "operations")
	h.pool = filepath.Join(r.root, "persistent-network")
	// The journal directory appears with its first record, as run() creates
	// it: an empty operations directory is an interrupted first publication
	// and every lane reader refuses it.
	if err := os.Mkdir(h.pool, 0700); err != nil {
		t.Fatal(err)
	}
	r.journal = h.journal
	return h
}

func (h *qualHistoryFixture) ensureJournal(t testing.TB) {
	t.Helper()
	if err := os.Mkdir(h.journal, 0700); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
}

// capture writes a capture with its journal pair.
func (h *qualHistoryFixture) capture(t testing.TB, id string, at time.Time) QualificationProvenance {
	t.Helper()
	h.ensureJournal(t)
	return h.r.capture(t, id, at)
}

// receipt is the template receipt for id, completed at at.
func (h *qualHistoryFixture) receipt(id string, at time.Time) Receipt {
	r := h.r.template.Receipt
	d := at.Sub(r.CompletedAt)
	r.OperationID = id
	r.StartedAt, r.CompletedAt = r.StartedAt.Add(d), at
	return r
}

// op writes a completed lane operation: its journal pair and, with pool, a
// released qualification allocation.
func (h *qualHistoryFixture) op(t testing.TB, id string, at time.Time, pool bool) {
	t.Helper()
	h.ensureJournal(t)
	r := h.receipt(id, at)
	if err := writeExclusive(h.journal, id+".intent.json", intent{GenerationSHA256: r.GenerationSHA256, OperationID: id, ProfileSHA256: r.ProfileSHA256, StartedAt: r.StartedAt}); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusive(h.journal, id+".receipt.json", r); err != nil {
		t.Fatal(err)
	}
	if pool {
		h.allocation(t, historyClaim(id, "ac-qualification-"+id, 1, r.StartedAt.Add(time.Second)), true)
	}
}

func historyClaim(id, namespace string, slot int, at time.Time) poolClaim {
	return poolClaim{Version: 1, ID: id, Namespace: namespace, Slot: slot, Owner: strings.Repeat("a", 64), Uplink: "eth0", CreatedAt: at, HostPolicySHA256: strings.Repeat("d", 64), NamespacePolicySHA256: strings.Repeat("e", 64), HostIfIndex: 12}
}

// allocation writes a claim's intent and active records, and its released
// record when released.
func (h *qualHistoryFixture) allocation(t testing.TB, c poolClaim, released bool) {
	t.Helper()
	phases := []string{".intent.json", ".active.json"}
	if released {
		phases = append(phases, ".released.json")
	}
	for _, phase := range phases {
		v := c
		if phase == ".intent.json" {
			v = poolBase(c)
		}
		if err := writeExclusive(h.pool, c.ID+phase, v); err != nil {
			t.Fatal(err)
		}
	}
}

func historyNames(t testing.TB, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// historyListing is every record of the three directories, by directory.
func (h *qualHistoryFixture) listing(t testing.TB) []string {
	var out []string
	for _, dir := range []string{h.journal, h.pool, filepath.Join(h.r.root, "qualification-provenance")} {
		for _, name := range historyNames(t, dir) {
			out = append(out, filepath.Base(dir)+"/"+name)
		}
	}
	sort.Strings(out)
	return out
}

func historySuffixes(names []string, id string) []string {
	var out []string
	for _, name := range names {
		if strings.HasPrefix(name, id+".") {
			out = append(out, strings.TrimPrefix(name, id))
		}
	}
	sort.Strings(out)
	return out
}

// historyStateValid is the readers' acceptance condition for one pruned
// operation: the journal pair with its complete pool history, a lone receipt
// with nothing or a set that still holds the released record, or nothing.
func historyStateValid(journal, pool []string, id string, original []string) string {
	j, p := historySuffixes(journal, id), historySuffixes(pool, id)
	released := false
	for _, s := range p {
		released = released || s == ".released.json"
	}
	switch fmt.Sprint(j) {
	case "[.intent.json .receipt.json]":
		if fmt.Sprint(p) != fmt.Sprint(original) {
			return fmt.Sprintf("%s: journal pair with pool %v (was %v)", id, p, original)
		}
	case "[.receipt.json]":
		if len(p) != 0 && !released {
			return fmt.Sprintf("%s: lone receipt with unreleased-looking pool %v", id, p)
		}
	case "[]":
		if len(p) != 0 {
			return fmt.Sprintf("%s: pool %v outlived the receipt", id, p)
		}
	default:
		return fmt.Sprintf("%s: journal %v", id, j)
	}
	return ""
}

// qualificationHistoryCrashInput is the history prune death child's input.
type qualificationHistoryCrashInput struct {
	Root string    `json:"root"`
	Lane string    `json:"lane"`
	Now  time.Time `json:"now"`
}

func (in qualificationHistoryCrashInput) prune(ctx context.Context) (int, error) {
	pin, err := pinQualificationWorkspace(in.Root)
	if err != nil {
		return 0, err
	}
	defer pin.Close()
	return pruneQualificationHistory(ctx, Profile{Workspace: in.Lane}, pin, in.Root, "", in.Now)
}

// hjQualificationHistoryPrune is the matrix row for the history prune. Eight
// operations are older than the age floor and sixteen are recent:
//
//   - 0, 1, 4, 7: journal pair and released allocation (pruned);
//   - 2: also a capture and acceptance (kept: referenced by its capture);
//   - 3: an unreleased qualification allocation (kept: unsettled);
//   - 5: a failed run without pool history (pruned);
//   - 6: a lone receipt and its released record, as an interrupted prune
//     leaves it (pruned);
//   - 8..23: the newest operations (kept);
//
// plus a fence and two tenant allocations (one released) that are never
// touched. Every kept record is payload, and every state a power cut,
// death or I/O error can leave must satisfy historyStateValid.
func hjQualificationHistoryPrune(t *testing.T) (*hjFixture, qualificationHistoryCrashInput) {
	t.Helper()
	h := newQualHistoryFixture(t)
	now := time.Now().UTC()
	victims := map[string][]string{}
	for i := 0; i < 24; i++ {
		id := retentionID(i)
		at := now.Add(-5*time.Hour + time.Duration(i)*retentionStep)
		if i < 8 {
			at = now.Add(-48*time.Hour + time.Duration(i)*retentionStep)
		}
		switch i {
		case 2:
			p := h.capture(t, id, at)
			h.r.accept(t, p, 1, at.Add(time.Second))
			h.allocation(t, historyClaim(id, "ac-qualification-"+id, 1, at), true)
		case 3:
			h.op(t, id, at, false)
			h.allocation(t, historyClaim(id, "ac-qualification-"+id, 1, at), false)
		case 5:
			h.op(t, id, at, false)
			victims[id] = nil
		case 6:
			h.op(t, id, at, true)
			for _, name := range []string{filepath.Join(h.journal, id+".intent.json"), filepath.Join(h.pool, id+".intent.json"), filepath.Join(h.pool, id+".active.json")} {
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
			victims[id] = []string{".released.json"}
		default:
			h.op(t, id, at, true)
			if i < 8 {
				victims[id] = []string{".active.json", ".intent.json", ".released.json"}
			}
		}
	}
	fenced := strings.Repeat("f0", 16)
	if err := writeExclusive(h.journal, fenced+".fence.json", FenceReceipt{Version: 1, Scope: "linux_smoke_fence", OperationID: fenced, ProfileSHA256: h.r.template.Receipt.ProfileSHA256, CreatedAt: now.Add(-72 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	h.allocation(t, historyClaim(strings.Repeat("a1", 16), "ac-persistent-"+strings.Repeat("a1", 16), 2, now.Add(-90*time.Hour)), false)
	h.allocation(t, historyClaim(strings.Repeat("a2", 16), "ac-persistent-"+strings.Repeat("a2", 16), 3, now.Add(-90*time.Hour)), true)
	var payload, want []string
	for _, name := range h.listing(t) {
		victim := false
		for id := range victims {
			victim = victim || strings.Contains(name, "/"+id+".")
		}
		if !victim {
			want = append(want, name)
			payload = append(payload, filepath.Join(h.r.root, strings.Replace(name, "operations/", "qualification/operations/", 1)))
		}
	}
	digest := retentionDigest(want)
	in := qualificationHistoryCrashInput{Root: h.r.root, Lane: h.lane, Now: now}
	ctx := context.Background()
	fx := &hjFixture{
		roots:   []string{h.r.root},
		payload: payload,
		attempt: func(bool) (string, error) {
			if _, err := in.prune(ctx); err != nil {
				return "", err
			}
			if got := h.listing(t); retentionDigest(got) != digest {
				return "", fmt.Errorf("prune left %v", got)
			}
			return digest, nil
		},
		// The listing counts only after a barrier on both directories.
		lookup: func() (string, bool, error) {
			for _, dir := range []string{h.journal, h.pool} {
				if err := syncDir(dir); err != nil {
					return "", false, err
				}
			}
			if retentionDigest(h.listing(t)) != digest {
				return "", false, nil
			}
			return digest, true, nil
		},
		// Every state the prune can leave is one the readers accept, so a
		// replay must finish the prune: a replay that refuses is a blocked
		// lane, not a safe failure.
		refused: func(error) bool { return false },
		state: func(list func(string) []string) string {
			journal, pool := list(h.journal), list(h.pool)
			for id, original := range victims {
				if v := historyStateValid(journal, pool, id, original); v != "" {
					return v
				}
			}
			return ""
		},
	}
	return fx, in
}

func TestQualificationHistoryPruneCrashChild(t *testing.T) {
	path := os.Getenv("SHAPEBOX_QUALIFICATION_HISTORY_PRUNE_CRASH")
	if path == "" {
		t.Skip("subprocess-only child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in qualificationHistoryCrashInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	pin, err := pinQualificationWorkspace(in.Root)
	if err != nil {
		t.Fatal(err)
	}
	armJournalDeath(t)
	_, err = pruneQualificationHistory(context.Background(), Profile{Workspace: in.Lane}, pin, in.Root, "", in.Now)
	t.Fatalf("crash boundary not reached: %v", err)
}

// The live readers accept the tree at every step: the lane journal scan, the
// lane's Lookup and clean check (through a lane profile, as production builds
// it), and the pool reader.
func historyReadersAccept(t *testing.T, h *qualHistoryFixture) {
	t.Helper()
	journal, err := scanJournal(context.Background(), h.journal, false, true, laneJournal)
	if err != nil {
		t.Fatal("lane journal refused", err)
	}
	lane := Profile{Workspace: filepath.Dir(h.journal), qualificationNetwork: true}
	if err = laneJournalClean(context.Background(), lane); err != nil {
		t.Fatal("lane clean check refused", err)
	}
	for id := range journal.Receipts {
		if _, err = lookup(context.Background(), lane, id); err != nil {
			t.Fatal("lane lookup refused", id, err)
		}
	}
	// readPool is also the drain verifier's pool check
	// (VerifyReleasedPersistentNetworkHistory), which then requires every
	// allocation released; this fixture keeps unreleased ones on purpose.
	if _, err := readPool(h.r.root); err != nil {
		t.Fatal("pool refused", err)
	}
}

// The prune reads every record durably before it removes anything, then
// removes in four steps (journal intents, pool intent and active records,
// pool released records, lone receipts), each followed by one fsync of its
// directory; every operation goes through the seam.
func TestQualificationHistoryPruneOrdersEveryOperationThroughTheSeam(t *testing.T) {
	fx, in := hjQualificationHistoryPrune(t)
	jino, pino := hjInode(t, filepath.Join(in.Lane, "operations")), hjInode(t, filepath.Join(in.Root, "persistent-network"))
	ops, err := recordSeam(t, nil, func() error { _, e := fx.attempt(true); return e })
	if err != nil {
		t.Fatal(err)
	}
	steps := map[string]uint64{"qualification-history-intent": jino, "qualification-history-pool": pino, "qualification-history-released": pino, "qualification-history-receipt": jino}
	order := []string{"qualification-history-intent", "qualification-history-pool", "qualification-history-released", "qualification-history-receipt"}
	unlinks := map[string][]string{}
	reads, step := 0, 0
	for i, op := range ops {
		if op.err != nil {
			t.Fatalf("operation %d failed: %+v", i, op)
		}
		switch {
		case op.kind == "fsync" && strings.HasPrefix(op.label, "read:"), op.kind == "dirfsync" && (strings.HasPrefix(op.label, "dir:") || strings.HasPrefix(op.label, "read:")):
			if len(unlinks) != 0 {
				t.Fatalf("read after a removal: %+v", op)
			}
			reads++
		case op.kind == "unlink":
			label, name, _ := strings.Cut(op.label, ":")
			if step >= len(order) || label != order[step] {
				t.Fatalf("unlink %s out of order (step %d)", op.label, step)
			}
			unlinks[label] = append(unlinks[label], name)
		case op.kind == "dirfsync" && steps[op.label] != 0:
			if step >= len(order) || op.label != order[step] || op.ino != steps[op.label] || len(unlinks[op.label]) == 0 {
				t.Fatalf("barrier %s at step %d ino %d", op.label, step, op.ino)
			}
			step++
		default:
			t.Fatalf("unexpected operation %d: %+v", i, op)
		}
	}
	id := func(i int, suffix string) string { return retentionID(i) + suffix }
	want := map[string][]string{
		"qualification-history-intent":   {id(0, ".intent.json"), id(1, ".intent.json"), id(4, ".intent.json"), id(5, ".intent.json"), id(7, ".intent.json")},
		"qualification-history-pool":     {id(0, ".active.json"), id(0, ".intent.json"), id(1, ".active.json"), id(1, ".intent.json"), id(4, ".active.json"), id(4, ".intent.json"), id(7, ".active.json"), id(7, ".intent.json")},
		"qualification-history-released": {id(0, ".released.json"), id(1, ".released.json"), id(4, ".released.json"), id(6, ".released.json"), id(7, ".released.json")},
		"qualification-history-receipt":  {id(0, ".receipt.json"), id(1, ".receipt.json"), id(4, ".receipt.json"), id(5, ".receipt.json"), id(6, ".receipt.json"), id(7, ".receipt.json")},
	}
	if step != 4 || !reflect.DeepEqual(unlinks, want) || reads == 0 {
		t.Fatalf("steps %d reads %d unlinks %v", step, reads, unlinks)
	}
	// Nothing left: the scans and their barriers, no removal.
	ops, err = recordSeam(t, nil, func() error { _, e := fx.attempt(false); return e })
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range ops {
		if op.kind == "unlink" || steps[op.label] != 0 {
			t.Fatalf("idle prune removed: %+v", op)
		}
	}
}

// An injected I/O error at any operation (before it runs, or after it took
// effect) is returned; no kept record is lost, every reader still accepts
// the tree, and a replay converges.
func TestQualificationHistoryPruneConvergesAfterAnyIOError(t *testing.T) {
	fx, _ := hjQualificationHistoryPrune(t)
	ops, err := recordSeam(t, nil, func() error { _, e := fx.attempt(true); return e })
	if err != nil {
		t.Fatal(err)
	}
	for i := range ops {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d-%s-after=%v", i, ops[i].label, after), func(t *testing.T) {
				fx, in := hjQualificationHistoryPrune(t)
				n := -1
				_, err := recordSeam(t, func(op durableOp) error {
					if !op.Done {
						n++
					}
					if n == i && op.Done == after {
						return unix.EIO
					}
					return nil
				}, func() error { _, e := fx.attempt(true); return e })
				// A record read that fails is reported as ErrRecoveryRequired
				// by the scanners (nothing has been removed yet); a removal or
				// its barrier reports the EIO itself.
				removal := ops[i].kind == "unlink" || strings.HasPrefix(ops[i].label, "qualification-history-")
				if err == nil || removal && !errors.Is(err, unix.EIO) || !removal && !errors.Is(err, unix.EIO) && !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("injected EIO not returned: %v", err)
				}
				for _, p := range fx.payload {
					if _, err := os.Stat(p); err != nil {
						t.Fatalf("kept record lost: %v", err)
					}
				}
				if v := fx.state(hjLiveListing); v != "" {
					t.Fatal(v)
				}
				historyReadersAccept(t, &qualHistoryFixture{r: &retentionCaptures{root: in.Root}, journal: filepath.Join(in.Lane, "operations")})
				if _, err = hjReplay(fx); err != nil {
					t.Fatal("replay", err)
				}
			})
		}
	}
}

// Anything unreadable or unexpected in the journal, the pool or the capture
// directory fails the prune before anything is removed. So does an
// unfinished operation (an intent without its receipt).
func TestQualificationHistoryPruneFailsClosed(t *testing.T) {
	for _, kind := range []string{"journal-corrupt", "journal-unfinished", "journal-unknown", "pool-corrupt", "pool-unknown", "capture-unknown", "pool-symlink"} {
		t.Run(kind, func(t *testing.T) {
			_, in := hjQualificationHistoryPrune(t)
			journal, pool := filepath.Join(in.Lane, "operations"), filepath.Join(in.Root, "persistent-network")
			var err error
			switch kind {
			case "journal-corrupt":
				err = os.WriteFile(filepath.Join(journal, strings.Repeat("b1", 16)+".receipt.json"), []byte("{"), 0600)
			case "journal-unfinished":
				err = writeExclusive(journal, strings.Repeat("b2", 16)+".intent.json", intent{OperationID: strings.Repeat("b2", 16), ProfileSHA256: strings.Repeat("c", 64), StartedAt: time.Now().UTC()})
			case "journal-unknown":
				err = os.WriteFile(filepath.Join(journal, "notes.txt"), nil, 0600)
			case "pool-corrupt":
				err = os.WriteFile(filepath.Join(pool, strings.Repeat("b3", 16)+".released.json"), []byte("{}"), 0600)
			case "pool-unknown":
				err = os.WriteFile(filepath.Join(pool, strings.Repeat("b4", 16)+".retired.json"), []byte("{}"), 0600)
			case "capture-unknown":
				err = os.WriteFile(filepath.Join(in.Root, "qualification-provenance", "stray"), nil, 0600)
			case "pool-symlink":
				err = os.Symlink(filepath.Join(pool, retentionID(0)+".released.json"), filepath.Join(pool, strings.Repeat("b5", 16)+".released.json"))
			}
			if err != nil {
				t.Fatal(err)
			}
			before := append(historyNames(t, journal), historyNames(t, pool)...)
			if _, err = in.prune(context.Background()); err == nil {
				t.Fatal("prune ignored", kind)
			}
			if after := append(historyNames(t, journal), historyNames(t, pool)...); !reflect.DeepEqual(before, after) {
				t.Fatalf("failed prune removed records")
			}
		})
	}
}

// The live pool reader accepts a released active-shaped allocation
// (qualification, or since tenant network retention a tenant one) with any
// of its earlier records already removed, and nothing else: never a
// stage-shaped (restore) midpoint.
func TestReadPoolAcceptsOnlyReleasedQualificationRetirement(t *testing.T) {
	id := strings.Repeat("c1", 16)
	q := historyClaim(id, "ac-qualification-"+id, 1, time.Now().UTC())
	tenant := historyClaim(id, "ac-persistent-"+id, 1, time.Now().UTC())
	restore := tenant
	restore.InnerIfIndex, restore.TapIfIndex, restore.NamespaceDevice, restore.NamespaceInode = 2, 3, 4, 5
	changed := q
	changed.HostIfIndex++
	moved := q
	moved.Slot++
	// A released record alone is the only proof the claim holds no slot, so
	// it must have the released shape: no live interface or namespace
	// identity, and the policy digests and host interface of an activation.
	tapped := q
	tapped.TapMAC = "02:00:00:00:00:01"
	unbound := q
	unbound.HostIfIndex = 0
	unpoliced := q
	unpoliced.HostPolicySHA256 = ""
	cases := []struct {
		name   string
		claim  poolClaim
		phases map[string]poolClaim
		ok     bool
	}{
		{"released", q, map[string]poolClaim{".released.json": q}, true},
		{"active-released", q, map[string]poolClaim{".active.json": q, ".released.json": q}, true},
		{"intent-released", q, map[string]poolClaim{".intent.json": poolBase(q), ".released.json": q}, true},
		{"full", q, map[string]poolClaim{".intent.json": poolBase(q), ".active.json": q, ".released.json": q}, true},
		{"active-only", q, map[string]poolClaim{".active.json": q}, false},
		// A tenant network prune's midpoints (design R1).
		{"tenant-released", tenant, map[string]poolClaim{".released.json": tenant}, true},
		{"tenant-active-released", tenant, map[string]poolClaim{".active.json": tenant, ".released.json": tenant}, true},
		{"tenant-restore-released", restore, map[string]poolClaim{".released.json": restore}, false},
		{"tenant-restore-staged-released", restore, map[string]poolClaim{".staged.json": restore, ".released.json": restore}, false},
		{"changed-active", q, map[string]poolClaim{".active.json": changed, ".released.json": q}, false},
		{"changed-intent", q, map[string]poolClaim{".intent.json": poolBase(moved), ".released.json": q}, false},
		{"intent-as-released", q, map[string]poolClaim{".released.json": poolBase(q)}, false},
		{"staged", q, map[string]poolClaim{".staged.json": q, ".released.json": q}, false},
		{"released-tap", tapped, map[string]poolClaim{".released.json": tapped}, false},
		{"released-no-host-interface", unbound, map[string]poolClaim{".released.json": unbound}, false},
		{"released-no-policy", unpoliced, map[string]poolClaim{".intent.json": poolBase(unpoliced), ".released.json": unpoliced}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			workspace := t.TempDir()
			if err := os.Chmod(workspace, 0700); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(workspace, "persistent-network")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			for phase, v := range c.phases {
				if err := writeExclusive(dir, id+phase, v); err != nil {
					t.Fatal(err)
				}
			}
			entries, present, err := readPoolRecords(workspace)
			if (err == nil) != c.ok {
				t.Fatalf("accepted=%v: %v", err == nil, err)
			}
			if c.ok && (!entries[id].Released || entries[id].Claim != c.claim || len(present[id]) != len(c.phases)) {
				t.Fatalf("entry %+v present %v", entries[id], present[id])
			}
			if c.ok {
				if err = VerifyReleasedPersistentNetworkHistory(workspace); err != nil {
					t.Fatal("drain verifier", err)
				}
			}
		})
	}
}

// historyLongRun drives n qualification runs through runQualification on a
// synthetic clock: each run captures (with the journal pair), allocates and
// releases its pool claim, and is accepted. It returns the largest journal,
// pool and capture directories seen.
func historyLongRun(t *testing.T, n int) (journal, pool, captures int) {
	h := newQualHistoryFixture(t)
	f := laneTestFleet(t)
	f.p.Workspace = h.r.root
	f.qualification.profile.Workspace = h.lane
	base := time.Now().UTC().Add(-time.Duration(n+1) * retentionStep)
	clock := base
	qualificationHistoryClock = func() time.Time { return clock }
	t.Cleanup(func() { qualificationHistoryClock = func() time.Time { return time.Now().UTC() } })
	tenant := strings.Repeat("a1", 16)
	h.allocation(t, historyClaim(tenant, "ac-persistent-"+tenant, 2, base), false)
	policy := func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }
	for i := 0; i < n; i++ {
		at := base.Add(time.Duration(i) * retentionStep)
		clock = at
		id := retentionID(i)
		execute := func(context.Context, Profile, string, PolicyObserver) (Receipt, error) {
			p := h.capture(t, id, at.Add(2*time.Minute))
			h.allocation(t, historyClaim(id, "ac-qualification-"+id, 1, p.Receipt.StartedAt.Add(time.Second)), true)
			h.r.accept(t, p, int64(i+1), at.Add(3*time.Minute))
			return p.Receipt, nil
		}
		if _, err := f.runQualification(context.Background(), id, policy, execute); err != nil {
			t.Fatalf("renewal %d: %v", i, err)
		}
		if j := len(historyNames(t, h.journal)); j > journal {
			journal = j
		}
		if p := len(historyNames(t, h.pool)); p > pool {
			pool = p
		}
		if c := h.r.captures(t); c > captures {
			captures = c
		}
	}
	// The tenant allocation was never touched, and every reader accepts the end state.
	if got := historySuffixes(historyNames(t, h.pool), tenant); fmt.Sprint(got) != "[.active.json .intent.json]" {
		t.Fatal("tenant allocation changed", got)
	}
	historyReadersAccept(t, h)
	// Exactly the operations the rule keeps remain.
	receipts := 0
	for _, name := range historyNames(t, h.journal) {
		if strings.HasSuffix(name, ".receipt.json") {
			receipts++
			if len(historySuffixes(historyNames(t, h.journal), strings.TrimSuffix(name, ".receipt.json"))) != 2 {
				t.Fatal("incomplete pair left", name)
			}
		}
	}
	if want := int(qualificationHistoryMinAge/retentionStep) + 1; receipts > want+1 || receipts < want-1 {
		t.Fatalf("%d operations retained, want about %d", receipts, want)
	}
	return journal, pool, captures
}

// More than 1200 renewals through runQualification: the journal never
// approaches its 2048-entry cap (it filled at renewal 1024 before this
// change) and the pool never approaches its 1024-allocation cap.
func TestQualificationHistoryRetentionLongRunRenewals(t *testing.T) {
	if testing.Short() {
		t.Skip("long run")
	}
	journal, pool, captures := historyLongRun(t, 1250)
	bound := int(qualificationHistoryMinAge/retentionStep) + 3
	if journal > 2*bound || pool > 3*bound+2 || captures > 16 {
		t.Fatalf("journal %d pool %d captures %d (bound %d operations)", journal, pool, captures, bound)
	}
	t.Logf("1250 renewals: largest journal %d, pool %d, captures %d", journal, pool, captures)
}

// More than 2000 qualification runs against a pool shared with tenant
// allocations (released and unreleased): the pool stays bounded and tenant
// records are never touched. Without retention the 1024th run would be
// refused by the pool reader (TestQualificationHistoryCapsRemainTheBackstop).
func TestQualificationHistoryRetentionLongRunPool(t *testing.T) {
	if testing.Short() {
		t.Skip("long run")
	}
	h := newQualHistoryFixture(t)
	base := time.Now().UTC().Add(-2200 * retentionStep)
	var tenants []string
	for i := 0; i < 20; i++ {
		// Distinct slots and link-name prefixes: unreleased claims hold both.
		id := fmt.Sprintf("%02x%030x", 0xa0+i, i)
		tenants = append(tenants, id)
		h.allocation(t, historyClaim(id, "ac-persistent-"+id, 2+i, base), i%2 == 1 || i < 2)
	}
	before := map[string]string{}
	for _, id := range tenants {
		before[id] = fmt.Sprint(historySuffixes(historyNames(t, h.pool), id))
	}
	most := 0
	for i := 0; i < 2100; i++ {
		at := base.Add(time.Duration(i) * retentionStep)
		if _, err := pruneQualificationHistory(context.Background(), Profile{Workspace: h.lane}, nil, h.r.root, retentionID(i), at); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		h.op(t, retentionID(i), at.Add(2*time.Minute), i%7 != 3) // every seventh run failed before network setup
		entries, err := readPool(h.r.root)
		if err != nil {
			t.Fatalf("run %d: pool refused: %v", i, err)
		}
		if len(entries) > most {
			most = len(entries)
		}
	}
	for _, id := range tenants {
		if got := fmt.Sprint(historySuffixes(historyNames(t, h.pool), id)); got != before[id] {
			t.Fatalf("tenant %s changed: %s -> %s", id, before[id], got)
		}
	}
	bound := int(qualificationHistoryMinAge/retentionStep) + 3 + len(tenants)
	if most > bound {
		t.Fatalf("pool held %d allocations, bound %d", most, bound)
	}
	historyReadersAccept(t, h)
	t.Logf("2100 runs: largest pool %d allocations (%d tenant)", most, len(tenants))
}

// The caps stay as backstops: a journal past 2048 entries and a pool past
// 1024 allocations are still refused, and the prune cannot read either, so
// it removes nothing.
func TestQualificationHistoryCapsRemainTheBackstop(t *testing.T) {
	h := newQualHistoryFixture(t)
	at := time.Now().UTC().Add(-2000 * retentionStep)
	for i := 0; i < persistentNetworkRecords+1; i++ {
		id := retentionID(i)
		h.allocation(t, historyClaim(id, "ac-qualification-"+id, 1, at), true)
	}
	if _, err := readPool(h.r.root); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("pool cap", err)
	}
	for i := 0; i < 1025; i++ {
		h.op(t, retentionID(i), at.Add(time.Duration(i)*retentionStep), false)
	}
	if _, err := scanJournal(context.Background(), h.journal, false, true, laneJournal); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("journal cap", err)
	}
	before := len(historyNames(t, h.journal)) + len(historyNames(t, h.pool))
	if _, err := pruneQualificationHistory(context.Background(), Profile{Workspace: h.lane}, nil, h.r.root, "", time.Now().UTC()); err == nil {
		t.Fatal("prune read past a cap")
	}
	if after := len(historyNames(t, h.journal)) + len(historyNames(t, h.pool)); after != before {
		t.Fatal("prune past a cap removed records")
	}
}

// runQualification runs the history prune after a successful capture prune,
// and defers it (every record stays) while a checkpoint publication is in
// flight; the deferral is reported only with a failed run.
func TestRunQualificationPrunesHistoryBeforeTheRun(t *testing.T) {
	h := newQualHistoryFixture(t)
	f := laneTestFleet(t)
	f.p.Workspace = h.r.root
	f.qualification.profile.Workspace = h.lane
	base := time.Now().UTC().Add(-200 * time.Hour)
	for i := 0; i < 40; i++ {
		h.op(t, retentionID(i), base.Add(time.Duration(i)*retentionStep), true)
	}
	policy := func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }
	stop := errors.New("stop")
	seen := 0
	execute := func(context.Context, Profile, string, PolicyObserver) (Receipt, error) {
		seen = len(historyNames(t, h.journal))
		return Receipt{}, stop
	}
	f.mu.Lock()
	f.checkpointActivities = map[string]*fleetCheckpointActivity{"owner": {done: make(chan struct{})}}
	f.mu.Unlock()
	if _, err := f.runQualification(context.Background(), retentionID(999), policy, execute); !errors.Is(err, stop) || !errors.Is(err, errQualificationPruneDeferred) {
		t.Fatal(err)
	}
	if seen != 80 {
		t.Fatalf("deferred prune removed history: %d", seen)
	}
	f.mu.Lock()
	f.checkpointActivities = nil
	f.mu.Unlock()
	if _, err := f.runQualification(context.Background(), retentionID(998), policy, execute); !errors.Is(err, stop) || errors.Is(err, errQualificationPruneDeferred) {
		t.Fatal(err)
	}
	if seen != 2*qualificationHistoryRetainNewest {
		t.Fatalf("run saw %d journal records", seen)
	}
	if got := len(historyNames(t, h.pool)); got != 3*qualificationHistoryRetainNewest {
		t.Fatalf("pool kept %d records", got)
	}
}

// While a reboot recovery fence holds the root, the prune (an ordinary
// writer of the lane workspace) refuses and removes nothing: the recovery
// inventory reads this history.
func TestQualificationHistoryPruneHonoursTheRecoveryFence(t *testing.T) {
	_, in := hjQualificationHistoryPrune(t)
	state := filepath.Join(in.Root, "recovery-state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	identity, err := RecoveryRegistryIdentity(state)
	if err != nil {
		t.Fatal(err)
	}
	lane := WithRecoveryState(Profile{Workspace: in.Root}, state, identity)
	lane.Workspace = in.Lane
	if err = os.Mkdir(filepath.Join(state, rebootRootKey(in.Root)), 0700); err != nil {
		t.Fatal(err)
	}
	journal, pool := filepath.Join(in.Lane, "operations"), filepath.Join(in.Root, "persistent-network")
	before := append(historyNames(t, journal), historyNames(t, pool)...)
	pin, err := pinQualificationWorkspace(in.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	if _, err = pruneQualificationHistory(context.Background(), lane, pin, in.Root, "", in.Now); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("prune under a recovery fence", err)
	}
	if after := append(historyNames(t, journal), historyNames(t, pool)...); !reflect.DeepEqual(before, after) {
		t.Fatal("fenced prune removed records")
	}
}

// An acceptance whose capture is already gone still keeps its operation: the
// rule keeps every operation with any record in the capture directory.
func TestQualificationHistoryPruneKeepsOrphanAcceptance(t *testing.T) {
	_, in := hjQualificationHistoryPrune(t)
	id := retentionID(2)
	if err := os.Remove(filepath.Join(in.Root, "qualification-provenance", id+".capture.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := in.prune(context.Background()); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(in.Lane, "operations")
	if got := fmt.Sprint(historySuffixes(historyNames(t, journal), id)); got != "[.intent.json .receipt.json]" {
		t.Fatal("operation with an orphan acceptance pruned", got)
	}
	if got := historySuffixes(historyNames(t, filepath.Join(in.Root, "persistent-network")), id); len(got) != 3 {
		t.Fatal("pool history of an operation with an orphan acceptance pruned", got)
	}
}

// Without a capture directory the capture prune returns before its own
// deferral check, so the history prune must defer by itself while a
// checkpoint publication is in flight.
func TestRunQualificationDefersHistoryPruneWithoutCaptureDirectory(t *testing.T) {
	h := newQualHistoryFixture(t)
	f := laneTestFleet(t)
	f.p.Workspace = h.r.root
	f.qualification.profile.Workspace = h.lane
	if err := os.RemoveAll(filepath.Join(h.r.root, "qualification-provenance")); err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Add(-200 * time.Hour)
	for i := 0; i < 40; i++ {
		h.op(t, retentionID(i), base.Add(time.Duration(i)*retentionStep), true)
	}
	policy := func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }
	stop := errors.New("stop")
	execute := func(context.Context, Profile, string, PolicyObserver) (Receipt, error) { return Receipt{}, stop }
	f.mu.Lock()
	f.checkpointActivities = map[string]*fleetCheckpointActivity{"owner": {done: make(chan struct{})}}
	f.mu.Unlock()
	if _, err := f.runQualification(context.Background(), retentionID(999), policy, execute); !errors.Is(err, stop) || !errors.Is(err, errQualificationPruneDeferred) {
		t.Fatal(err)
	}
	if j, p := len(historyNames(t, h.journal)), len(historyNames(t, h.pool)); j != 80 || p != 120 {
		t.Fatalf("deferred prune removed history: journal %d pool %d", j, p)
	}
	f.mu.Lock()
	f.checkpointActivities = nil
	f.mu.Unlock()
	if _, err := f.runQualification(context.Background(), retentionID(998), policy, execute); !errors.Is(err, stop) || errors.Is(err, errQualificationPruneDeferred) {
		t.Fatal(err)
	}
	if j := len(historyNames(t, h.journal)); j != 2*qualificationHistoryRetainNewest {
		t.Fatalf("prune without a capture directory kept %d journal records", j)
	}
}
