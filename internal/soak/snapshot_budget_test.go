package soak

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestSnapshotBudgetConfig(t *testing.T) {
	cfg := testConfig(t, Target{Name: "cp", URL: "http://127.0.0.1:1"})
	cfg.SampleInterval, cfg.PollInterval = Duration{time.Minute}, Duration{time.Second}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	for _, test := range []struct {
		prefix string
		budget SnapshotBudget
		valid  bool
	}{
		{"", 0, true}, {`"snapshot_budget":1,`, 1, true}, {`"snapshot_budget":512,`, 512, true},
		{`"snapshot_budget":0,`, 0, false}, {`"snapshot_budget":513,`, 0, false},
		{`"snapshot_budget":-1,`, 0, false}, {`"snapshot_budget":null,`, 0, false},
		{`"snapshot_budget":1.5,`, 0, false}, {`"snapshot_budget":1,"snapshot_budget":2,`, 0, false},
	} {
		if err := os.WriteFile(path, []byte("{"+test.prefix+string(raw[1:])), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadConfig(path)
		if (err == nil) != test.valid || test.valid && got.SnapshotBudget != test.budget {
			t.Fatalf("%s budget %d error %v", test.prefix, got.SnapshotBudget, err)
		}
	}
}

func TestSnapshotBudgetSharedByConcurrentActions(t *testing.T) {
	f := newFakeCluster()
	r, _ := canaryRunner(t, f, false)
	r.Cfg.MaxMachines = 24
	r.Cfg.SnapshotBudget = 3
	r.Cfg.Mix = Mix{Create: 1, Snapshot: 1, SnapshotRestore: 1}
	r.phase.Store(PhaseSteady)
	for range 12 {
		mustRun(t, r, "create")
	}
	var captures int
	f.onSnapshot = func() { captures++ } // fakeCluster holds its mutex
	mustRun(t, r, "snapshot")
	mustRun(t, r, "snapshot_restore")
	// The first two snapshots were deleted. All remaining workers race
	// for one slot, including workers reserving a restore machine.
	start := make(chan struct{})
	var wg sync.WaitGroup
	for w := 1; w <= 32; w++ {
		wg.Go(func() {
			<-start
			r.runAction(t.Context(), w, []string{"snapshot", "snapshot_restore"}[w%2])
		})
	}
	close(start)
	wg.Wait()
	if captures != 3 || r.fleet.snapshotAttempts != 3 || f.snapDeletes.Load() != 3 ||
		r.fleet.pending != 0 || len(r.fleet.snapshots) != 0 || f.restores < 1 {
		t.Fatal("capture budget, restore reservation or cleanup mismatch")
	}
	before := f.actions.Load()
	for _, action := range []string{"snapshot", "snapshot_restore"} {
		if r.runAction(t.Context(), 1, action) || f.actions.Load() != before || r.fleet.pending != 0 {
			t.Fatal("exhausted budget stopped a source or leaked a reservation")
		}
	}
	r.Rand = func(n int) int { return n - 1 }
	if r.pick() != "create" {
		t.Fatal("exhausted action still eligible")
	}
	r.phase.Store(PhaseDrain)
	if r.drain(t.Context()) != 0 {
		t.Fatal("budget blocked cleanup")
	}
}

func TestSnapshotBudgetUncertainAdmission(t *testing.T) {
	for _, action := range []string{"snapshot", "snapshot_restore"} {
		f := newFakeCluster()
		r, _ := canaryRunner(t, f, false)
		r.Cfg.SnapshotBudget = 1
		r.phase.Store(PhaseSteady)
		mustRun(t, r, "create")
		api := &lostAdmission{fakeCluster: f, cancel: func() {}}
		r.API = api
		mustRun(t, r, action)
		if api.lost == "" || r.fleet.unconfirmedSnapshots != 1 || r.fleet.pending != 0 {
			t.Fatal("missing uncertain admission")
		}
		r.API = f
		if r.runAction(t.Context(), 1, "snapshot") || r.runAction(t.Context(), 1, "snapshot_restore") || len(f.snapshots) != 1 {
			t.Fatal("uncertain admission refunded")
		}
	}
}

type budgetStopFailure struct{ *fakeCluster }

func (f budgetStopFailure) Act(ctx context.Context, action, machine string) (string, error) {
	if action == "stop" {
		return "", context.Canceled
	}
	return f.fakeCluster.Act(ctx, action, machine)
}

func TestSnapshotBudgetNoCaptureOnStopFailure(t *testing.T) {
	f := newFakeCluster()
	r, _ := canaryRunner(t, f, false)
	r.Cfg.SnapshotBudget = 1
	r.phase.Store(PhaseSteady)
	for _, action := range []string{"snapshot", "snapshot_restore"} {
		if r.runAction(t.Context(), 1, action) {
			t.Fatal("missing source")
		}
		mustRun(t, r, "create")
		r.API = budgetStopFailure{f}
		mustRun(t, r, action)
		r.API = f
		if r.fleet.snapshotAttempts != 0 || r.fleet.pending != 0 {
			t.Fatal("failed stop leaked a reservation")
		}
	}
	mustRun(t, r, "create")
	mustRun(t, r, "snapshot")
	if f.snapDeletes.Load() != 1 {
		t.Fatal("failed prerequisite used a capture slot")
	}
}

func TestSnapshotBudgetSavedInRunInfo(t *testing.T) {
	f := newFakeCluster()
	var dir string
	runFake(t, f, func(c *Config) {
		dir = c.OutputDirectory
		c.SnapshotBudget = 1
		c.Mix = Mix{Create: 1, Snapshot: 1}
	})
	info, err := readRunInfo(dir)
	if err != nil || info.SnapshotBudget != 1 || info.SnapshotAttempts != 1 {
		t.Fatalf("budget %d attempts %d error %v", info.SnapshotBudget, info.SnapshotAttempts, err)
	}
}

func TestSnapshotAttemptReconciliation(t *testing.T) {
	a, b := overlapping()
	a.events = []Event{
		{Time: at(4), Phase: PhaseSteady, Action: "snapshot_create", Worker: 1, Machine: "m00001", Outcome: "failure", Error: "timeout", Seconds: 2},
		{Time: at(5), Phase: PhaseSteady, Action: "snapshot_create", Worker: 2, Machine: "m00002", Outcome: "success", Seconds: 1},
		{Time: at(6), Phase: PhaseSteady, Action: "snapshot_delete", Worker: 2, Machine: "m00002", Outcome: "success", Seconds: 1},
	}
	a.snapshot = true
	da, db := writeRun(t, a), writeRun(t, b)
	info, err := readRunInfo(da)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		attempts int
		budget   SnapshotBudget
		want     string
	}{
		{2, 2, "pass"}, {2, 1, "fail"}, {1, 2, "fail"}, {3, 3, "fail"},
	} {
		info.SnapshotAttempts, info.SnapshotBudget = tc.attempts, tc.budget
		data, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(da, RunFile), data, 0600); err != nil {
			t.Fatal(err)
		}
		one, err := BuildReport(da)
		if err != nil {
			t.Fatal(err)
		}
		both, err := Combine([]string{db, da})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range []Report{one, both} {
			c := check(r, "run_snapshot_budget")
			if c == nil || c.Target != a.id || c.Final != 2 || c.Status != tc.want {
				t.Errorf("%+v: %+v", tc, c)
			}
		}
	}
}
