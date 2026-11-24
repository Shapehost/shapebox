//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// historyFleet is a lane fleet over a qualHistoryFixture holding 40
// completed operations older than the age floor, each with a released
// qualification allocation: a completed prune keeps the 16 newest.
func historyFleet(t *testing.T) (*PersistentFleet, *qualHistoryFixture) {
	t.Helper()
	h := newQualHistoryFixture(t)
	f := laneTestFleet(t)
	f.p.Workspace = h.r.root
	f.qualification.profile.Workspace = h.lane
	base := time.Now().UTC().Add(-200 * time.Hour)
	for i := 0; i < 40; i++ {
		h.op(t, retentionID(i), base.Add(time.Duration(i)*retentionStep), true)
	}
	return f, h
}

func setDurableHook(t *testing.T, hook func(durableOp) error) {
	t.Helper()
	if durableHook != nil {
		t.Fatal("hook installed")
	}
	durableHook = hook
	t.Cleanup(func() { durableHook = nil })
}

func setPoolWait(t *testing.T, d time.Duration) {
	t.Helper()
	old := qualificationHistoryPoolWait
	qualificationHistoryPoolWait = d
	t.Cleanup(func() { qualificationHistoryPoolWait = old })
}

// holdPoolLock holds the shared pool lock as another transaction would
// (its own open file description) until the returned release runs.
func holdPoolLock(t *testing.T) func() {
	t.Helper()
	requirePoolTransactionLock(t)
	lock, err := poolLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release := func() { once.Do(func() { lock.Close() }) }
	t.Cleanup(release)
	return release
}

// Only the pool-lock wait is bounded. The durable scans run under the
// caller's context alone: a scan slower than the old 5 s bound on the whole
// prune (a slow disk) still completes the prune instead of failing every
// renewal with a deadline.
func TestQualificationHistoryPruneSlowScanStillCompletes(t *testing.T) {
	f, h := historyFleet(t)
	var once sync.Once
	setDurableHook(t, func(op durableOp) error {
		if !op.Done && op.Kind == "fsync" && strings.HasPrefix(op.Label, "read:") {
			once.Do(func() { time.Sleep(5500 * time.Millisecond) })
		}
		return nil
	})
	f.mu.Lock()
	err := f.pruneQualificationHistoryLocked(context.Background(), "")
	f.mu.Unlock()
	if err != nil {
		t.Fatal("slow scan failed the prune", err)
	}
	if j := len(historyNames(t, h.journal)); j != 2*qualificationHistoryRetainNewest {
		t.Fatalf("journal kept %d records", j)
	}
}

// A pool held past qualificationHistoryPoolWait skips the prune with
// errQualificationHistoryBusy and removes nothing; a held lane workspace
// returns ErrBusy at once; the caller's own cancellation during the wait is
// returned as itself, not as busy.
func TestQualificationHistoryPruneBoundsOnlyThePoolWait(t *testing.T) {
	_, in := hjQualificationHistoryPrune(t)
	journal, pool := filepath.Join(in.Lane, "operations"), filepath.Join(in.Root, "persistent-network")
	before := append(historyNames(t, journal), historyNames(t, pool)...)
	unchanged := func(what string) {
		t.Helper()
		if after := append(historyNames(t, journal), historyNames(t, pool)...); !reflect.DeepEqual(before, after) {
			t.Fatal(what, "removed records")
		}
	}
	setPoolWait(t, 200*time.Millisecond)
	release := holdPoolLock(t)
	start := time.Now()
	if _, err := in.prune(context.Background()); !errors.Is(err, errQualificationHistoryBusy) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("busy pool", err)
	}
	if elapsed := time.Since(start); elapsed < 200*time.Millisecond || elapsed > 3*time.Second {
		t.Fatal("pool wait", elapsed)
	}
	unchanged("busy prune")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := in.prune(ctx); !errors.Is(err, context.Canceled) || errors.Is(err, errQualificationHistoryBusy) {
		t.Fatal("cancelled wait", err)
	}
	unchanged("cancelled prune")
	// The caller's own deadline, expiring inside the wait, is the caller's
	// failure, not a busy pool.
	ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := in.prune(ctx); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errQualificationHistoryBusy) {
		t.Fatal("caller deadline", err)
	}
	unchanged("expired prune")
	release()

	fd, err := unix.Open(in.Lane, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if _, err = in.prune(context.Background()); !errors.Is(err, ErrBusy) {
		t.Fatal("held lane", err)
	}
	unix.Close(fd)
	unchanged("lane-busy prune")
	if _, err = in.prune(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Every retention prune that does not complete is counted and reported
// through the hook (outside f.mu); a completed prune resets the consecutive
// count and reports nothing.
func TestRunQualificationReportsIncompleteRetention(t *testing.T) {
	f, h := historyFleet(t)
	var events []QualificationRetentionEvent
	if err := f.SetQualificationRetentionReport(func(e QualificationRetentionEvent) {
		if !f.mu.TryLock() {
			t.Error("report called with f.mu held")
		} else {
			f.mu.Unlock()
		}
		events = append(events, e)
	}); err != nil {
		t.Fatal(err)
	}
	policy := func(context.Context, string) (string, error) { return strings.Repeat("a", 64), nil }
	stop := errors.New("stop")
	execute := func(context.Context, Profile, string, PolicyObserver) (Receipt, error) { return Receipt{}, stop }
	n := 900
	renew := func() {
		t.Helper()
		n++
		if _, err := f.runQualification(context.Background(), retentionID(n), policy, execute); !errors.Is(err, stop) {
			t.Fatal(err)
		}
	}
	ev := func(prune, outcome, class string, incomplete uint64) QualificationRetentionEvent {
		return QualificationRetentionEvent{Version: 1, Event: "qualification_retention_incomplete", Prune: prune, Outcome: outcome, Class: class, Incomplete: incomplete}
	}
	expect := func(want ...QualificationRetentionEvent) {
		t.Helper()
		if len(want) == 0 {
			want = nil
		}
		if !reflect.DeepEqual(events, want) {
			t.Fatalf("events %+v, want %+v", events, want)
		}
		events = nil
	}

	// A checkpoint publication in flight defers the capture prune, so the
	// history prune does not run.
	f.mu.Lock()
	f.checkpointActivities = map[string]*fleetCheckpointActivity{"owner": {done: make(chan struct{})}}
	f.mu.Unlock()
	renew()
	expect(ev("provenance", "deferred", "in_flight_session", 1), ev("history", "not_run", "capture_prune_incomplete", 1))
	renew()
	expect(ev("provenance", "deferred", "in_flight_session", 2), ev("history", "not_run", "capture_prune_incomplete", 2))
	f.mu.Lock()
	f.checkpointActivities = nil
	f.mu.Unlock()

	// A pool held past the wait skips the history prune and the tenant
	// network prune (which completed above: the owner-level checkpoint
	// activity only keeps that owner's allocations).
	setPoolWait(t, 100*time.Millisecond)
	release := holdPoolLock(t)
	renew()
	expect(ev("history", "busy", "pool_lock", 3), ev("tenant_network", "busy", "pool_lock", 1))
	if j := len(historyNames(t, h.journal)); j != 80 {
		t.Fatalf("busy prune removed history: %d", j)
	}
	release()

	renew()
	expect()
	if j := len(historyNames(t, h.journal)); j != 2*qualificationHistoryRetainNewest {
		t.Fatalf("journal kept %d records", j)
	}
	got, err := f.QualificationRetention()
	if err != nil {
		t.Fatal(err)
	}
	// The pool holds only qualification allocations, which the tenant
	// prune never classifies; the occupancy is the last prune's.
	if !got.Pool.Observed || got.Pool.Limit != persistentNetworkRecords || got.Pool.Removed != 0 || got.Pool.Kept != (TenantNetworkKept{}) || got.Pool.Allocations < 1 {
		t.Fatalf("pool occupancy %+v", got.Pool)
	}
	got.Pool = TenantNetworkPoolOccupancy{}
	want := QualificationRetentionSnapshot{Version: 1,
		Provenance:    QualificationRetentionCounters{Completed: 2, Deferred: 2},
		History:       QualificationRetentionCounters{Completed: 1, Busy: 1, NotRun: 2},
		TenantNetwork: QualificationRetentionCounters{Completed: 3, Busy: 1}}
	if got != want {
		t.Fatalf("counters %+v, want %+v", got, want)
	}

	// Without a hook the outcome is still counted. (The lane's clean check
	// reads the journal before the prunes run, so the damage is in the pool,
	// which only the history prune reads here.)
	if err = f.SetQualificationRetentionReport(nil); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(h.pool, strings.Repeat("b3", 16)+".released.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	n++
	if _, err = f.runQualification(context.Background(), retentionID(n), policy, execute); err == nil {
		t.Fatal("unreadable journal ignored")
	}
	if got, _ = f.QualificationRetention(); got.History.Failed != 1 || got.History.Incomplete != 1 {
		t.Fatalf("failed prune not counted: %+v", got.History)
	}
}

func TestClassifyQualificationRetention(t *testing.T) {
	for _, c := range []struct {
		err            error
		notRun         bool
		outcome, class string
	}{
		{nil, false, "completed", ""},
		{nil, true, "not_run", "capture_prune_incomplete"},
		{errQualificationPruneDeferred, false, "deferred", "in_flight_session"},
		{errQualificationHistoryBusy, false, "busy", "pool_lock"},
		{errTenantNetworkOwnerBusy, false, "busy", "owner_busy"},
		{ErrBusy, false, "busy", "lane_lock"},
		{fmt.Errorf("scan: %w", context.Canceled), false, "failed", "canceled"},
		{context.DeadlineExceeded, false, "failed", "deadline"},
		{ErrRecoveryRequired, false, "failed", "recovery_required"},
		{unix.EIO, false, "failed", "io"},
	} {
		if outcome, class := classifyQualificationRetention(c.err, c.notRun); outcome != c.outcome || class != c.class {
			t.Errorf("%v %v: %s %s", c.err, c.notRun, outcome, class)
		}
	}
}

// A cancellation at any point either stops the prune before its first unlink
// (nothing removed, the cancellation returned) or, once removal started, is
// ignored: every step and its barrier run and the prune completes. No
// cancellation leaves a half-applied, un-fsynced step or a durable midpoint.
func TestQualificationHistoryPruneCancellationNeverSplitsRemoval(t *testing.T) {
	fx, _ := hjQualificationHistoryPrune(t)
	ops, err := recordSeam(t, nil, func() error { _, e := fx.attempt(true); return e })
	if err != nil {
		t.Fatal(err)
	}
	first := -1
	for i, op := range ops {
		if op.kind == "unlink" {
			first = i
			break
		}
	}
	if first < 1 {
		t.Fatal("no removal recorded")
	}
	for i := range ops {
		t.Run(fmt.Sprintf("%d-%s-%s", i, ops[i].kind, ops[i].label), func(t *testing.T) {
			fx, in := hjQualificationHistoryPrune(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			n := -1
			barriers := 0
			recorded, err := recordSeam(t, func(op durableOp) error {
				if op.Done {
					n++
					if n == i {
						cancel()
					}
				}
				return nil
			}, func() error { _, e := in.prune(ctx); return e })
			for _, op := range recorded {
				if op.kind == "dirfsync" && strings.HasPrefix(op.label, "qualification-history-") {
					barriers++
				}
			}
			journal, pool := hjLiveListing(filepath.Join(in.Lane, "operations")), hjLiveListing(filepath.Join(in.Root, "persistent-network"))
			if i < first {
				if !errors.Is(err, context.Canceled) {
					t.Fatal("cancel before removal", err)
				}
				for _, op := range recorded {
					if op.kind == "unlink" {
						t.Fatal("removed after a cancellation", op)
					}
				}
			} else {
				if err != nil {
					t.Fatal("cancel during removal", err)
				}
				if _, found, err := fx.lookup(); err != nil || !found || barriers != 4 {
					t.Fatalf("removal not finished: found %v barriers %d err %v (journal %v pool %v)", found, barriers, err, journal, pool)
				}
			}
			if v := fx.state(hjLiveListing); v != "" {
				t.Fatal(v)
			}
		})
	}
}

// stagedOwnershipNetworkClaim reads the whole pool outside f.mu, so it takes
// the shared pool lock like every other in-process pool reader: while another
// transaction (or the history prune) holds it, the read waits, here until the
// caller's deadline, instead of racing a removal. It releases the lock.
func TestStagedOwnershipNetworkClaimTakesThePoolLock(t *testing.T) {
	requirePoolTransactionLock(t)
	h := newQualHistoryFixture(t)
	stage := PersistentNetworkStage{}
	s := &persistentSession{id: retentionID(1), p: Profile{networkWorkspace: h.r.root}, restoreNetworkStage: &stage, network: &PersistentNetwork{}}
	call := func(d time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		_, err := s.stagedOwnershipNetworkClaim(ctx)
		return err
	}
	// No staged entry: refused, without waiting.
	if err := call(5 * time.Second); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("free pool", err)
	}
	release := holdPoolLock(t)
	// The wait ends at the caller's deadline, not at poolLock's own 20 s
	// ceiling: the restore launch's context is threaded through.
	start := time.Now()
	if err := call(150 * time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("read the pool while its lock was held", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatal("pool wait ignored the caller's deadline", elapsed)
	}
	release()
	if err := call(5 * time.Second); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("after release", err)
	}
	// The call released the lock: another transaction takes it at once.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	lock, err := poolLock(ctx)
	if err != nil {
		t.Fatal("pool lock leaked", err)
	}
	lock.Close()
}

// The drain verifier's pool check reads without the pool lock (it runs in
// the installer's process). Every pool state an interrupted history prune
// can leave, with every allocation released, passes it; an unreleased
// allocation is still refused.
func TestDrainVerifierAcceptsEveryPrunePoolMidpoint(t *testing.T) {
	for _, keep := range [][]string{
		{".intent.json", ".active.json", ".released.json"},
		{".active.json", ".released.json"},
		{".intent.json", ".released.json"},
		{".released.json"},
		nil,
	} {
		t.Run(fmt.Sprint(keep), func(t *testing.T) {
			h := newQualHistoryFixture(t)
			at := time.Now().UTC().Add(-48 * time.Hour)
			id := retentionID(0)
			h.allocation(t, historyClaim(id, "ac-qualification-"+id, 1, at), true)
			tenant := strings.Repeat("a2", 16)
			h.allocation(t, historyClaim(tenant, "ac-persistent-"+tenant, 3, at), true)
			for _, phase := range []string{".intent.json", ".active.json", ".released.json"} {
				kept := false
				for _, k := range keep {
					kept = kept || k == phase
				}
				if !kept {
					if err := os.Remove(filepath.Join(h.pool, id+phase)); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := VerifyReleasedPersistentNetworkHistory(h.r.root); err != nil {
				t.Fatal("drain verifier refused a prune midpoint", err)
			}
			other := strings.Repeat("a3", 16)
			h.allocation(t, historyClaim(other, "ac-qualification-"+other, 2, at), false)
			if err := VerifyReleasedPersistentNetworkHistory(h.r.root); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("unreleased allocation passed", err)
			}
		})
	}
}

// The legacy root journal (<root>/operations, which the lane replaced) is
// never pruned, so a receipt there without its intent is damage: the lane's
// legacy lookups refuse it, as they did before history retention, while the
// same receipt with its intent is still returned.
func TestLegacyRootJournalRefusesLoneReceipt(t *testing.T) {
	f, h := historyFleet(t)
	legacy := filepath.Join(h.r.root, "operations")
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("c1", 16)
	r := h.receipt(id, time.Now().UTC().Add(-72*time.Hour))
	if err := writeExclusive(legacy, id+".intent.json", intent{GenerationSHA256: r.GenerationSHA256, OperationID: id, ProfileSHA256: r.ProfileSHA256, StartedAt: r.StartedAt}); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusive(legacy, id+".receipt.json", r); err != nil {
		t.Fatal(err)
	}
	if got, err := f.LookupQualification(context.Background(), id); err != nil || !reflect.DeepEqual(got, r) {
		t.Fatal("legacy pair", err)
	}
	if err := os.Remove(filepath.Join(legacy, id+".intent.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.LookupQualification(context.Background(), id); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("legacy lone receipt accepted by lookup", err)
	}
	if _, err := f.FenceQualification(context.Background(), id); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("legacy lone receipt accepted by fence", err)
	}
	if err := laneJournalClean(context.Background(), f.p); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("legacy lone receipt passed the switch-over check", err)
	}
}
