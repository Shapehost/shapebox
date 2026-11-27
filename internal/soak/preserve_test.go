package soak

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// runPreserve runs the fake cluster under ctx with a long steady phase, so a
// run that is not ended by a failure or ctx times the test out.
func runPreserve(t *testing.T, ctx context.Context, f *fakeCluster, preserve bool, mutate func(*Config)) (Report, Config) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(f.cpMetrics()))
	}))
	defer srv.Close()
	c := testConfig(t, Target{Name: "control-plane", URL: srv.URL + "/metrics"})
	c.Duration = Duration{time.Hour}
	c.Workers, c.MaxMachines, c.SessionWorkers = 3, 3, 1
	c.Mix = Mix{Create: 1, CheckpointCycle: 3}
	c.DrainTimeout = Duration{5 * time.Second}
	c.PreserveOnFailure = preserve
	if mutate != nil {
		mutate(&c)
	}
	rec, err := OpenRecorder(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Cfg: c, API: f, Rec: rec, Scraper: NewScraper(c.KeepBucketsFor)}
	done := make(chan struct{})
	var rep Report
	go func() {
		defer close(done)
		rep, err = r.Run(ctx, "keep")
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("run did not end: the failure did not stop the steady phase")
	}
	if err != nil {
		t.Fatal(err)
	}
	return rep, c
}

// failFirstSuspendOnceFull fails m0001's suspend once three machines exist,
// so healthy machines are present when the failure happens.
func failFirstSuspendOnceFull(f *fakeCluster, action, machine string) bool {
	return action == "suspend" && machine == "m0001" && len(f.machines) >= 3
}

// actsAfterFailure returns m0001's Act calls after its failing suspend.
func actsAfterFailure(t *testing.T, f *fakeCluster) []string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	last := -1
	for i, a := range f.actLog {
		if a == "suspend:m0001" {
			last = i
		}
	}
	if last < 0 {
		t.Fatalf("m0001 was never suspended: %v", f.actLog)
	}
	var out []string
	for _, a := range f.actLog[last+1:] {
		if strings.HasSuffix(a, ":m0001") {
			out = append(out, a)
		}
	}
	return out
}

func checkKeptOnly(t *testing.T, f *fakeCluster, id string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.machines) != 1 || f.machines[id] == nil {
		ids := []string{}
		for k := range f.machines {
			ids = append(ids, k)
		}
		t.Fatalf("want only %s left, have %v", id, ids)
	}
	if got := f.machines[id].Observed; got != "recovery_required" {
		t.Fatalf("kept machine was changed: %s", got)
	}
}

func TestPreserveKeepsOnlyTheFailedMachine(t *testing.T) {
	f := newFakeCluster()
	f.failAct = failFirstSuspendOnceFull
	rep, c := runPreserve(t, context.Background(), f, true, nil)
	if extra := actsAfterFailure(t, f); len(extra) != 0 {
		t.Fatalf("failed machine got more actions: %v", extra)
	}
	checkKeptOnly(t, f, "m0001")
	p, err := ReadPreserved(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if !p.DrainFinished || p.RunID != "keep" || len(p.Kept) != 1 {
		t.Fatalf("record: %+v", p)
	}
	k := p.Kept[0]
	if k.MachineID != "m0001" || !strings.HasPrefix(k.Label, "m") || k.State != "recovery_required" {
		t.Fatalf("kept: %+v", k)
	}
	if p.Failure.Action != "suspend" || p.Failure.Outcome != "failure" || p.Failure.Error != "bad_state" || p.Failure.Machine != k.Label {
		t.Fatalf("failure event: %+v", p.Failure)
	}
	if k.LastSuccess == nil || k.LastSuccess.Outcome != "success" || k.LastSuccess.Machine != k.Label || k.LastSuccess.Time.After(p.Failure.Time) {
		t.Fatalf("last success: %+v", k.LastSuccess)
	}
	if fi, err := os.Stat(filepath.Join(c.OutputDirectory, PreservedFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("record mode: %v %v", fi, err)
	}
	if rep.Pass {
		t.Fatalf("preserved failure passed:\n%s", Markdown(rep))
	}
	if ch := check(rep, "preserved_on_failure"); ch == nil || ch.Status != "fail" || !strings.Contains(ch.Detail, k.Label) || strings.Contains(ch.Detail, "m0001") {
		t.Fatalf("preserved check: %+v", ch)
	}
	if ch := check(rep, "drain_complete"); ch == nil || ch.Status != "pass" {
		t.Fatalf("healthy machines must drain: %+v", ch)
	}
	// Healthy machines were drained by the drain phase.
	var drained int
	for _, a := range rep.Actions {
		if a.Action == "drain_delete" {
			drained = a.Count
		}
	}
	if drained != 2 {
		t.Fatalf("want 2 drain deletes, got %d: %+v", drained, rep.Actions)
	}
}

func TestPreserveRecordWrittenBeforeDrain(t *testing.T) {
	f := newFakeCluster()
	f.failAct = failFirstSuspendOnceFull
	var dir string
	var mu sync.Mutex
	var interim *Preserved
	f.onAct = func(action, machine string) {
		mu.Lock()
		defer mu.Unlock()
		if action == "delete" && interim == nil && dir != "" {
			if p, err := ReadPreserved(dir); err == nil {
				interim = &p
			}
		}
	}
	_, _ = runPreserve(t, context.Background(), f, true, func(c *Config) { dir = c.OutputDirectory })
	mu.Lock()
	defer mu.Unlock()
	// The interim record carries the state the failed action observed.
	if interim == nil || interim.DrainFinished || len(interim.Kept) != 1 || interim.Kept[0].MachineID != "m0001" || interim.Kept[0].State != "recovery_required" {
		t.Fatalf("no record before the drain: %+v", interim)
	}
}

func TestPreserveDefaultUnchanged(t *testing.T) {
	f := newFakeCluster()
	f.failAct = failFirstSuspendOnceFull
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// Without the option the failure does not end the run; stop it.
		for {
			f.mu.Lock()
			failed := false
			if m := f.machines["m0001"]; m != nil && m.Observed == "recovery_required" {
				failed = true
			}
			f.mu.Unlock()
			if failed {
				time.Sleep(20 * time.Millisecond)
				cancel()
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	rep, c := runPreserve(t, ctx, f, false, nil)
	f.mu.Lock()
	left := len(f.machines)
	f.mu.Unlock()
	if left != 0 {
		t.Fatalf("default drain must delete every machine, %d left", left)
	}
	if _, err := os.Stat(filepath.Join(c.OutputDirectory, PreservedFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("default run wrote %s: %v", PreservedFile, err)
	}
	if check(rep, "preserved_on_failure") != nil {
		t.Fatal("default report gained a preserve check")
	}
	b, _ := os.ReadFile(filepath.Join(c.OutputDirectory, RunFile))
	if strings.Contains(string(b), "preserve") {
		t.Fatalf("default run.json changed: %s", b)
	}
}

func TestPreserveHonouredAfterSignal(t *testing.T) {
	f := newFakeCluster()
	f.failAct = failFirstSuspendOnceFull
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The signal arrives as soon as the failure has happened, while the
	// steady phase is winding down and before the drain.
	f.onAct = func(action, machine string) {
		f.mu.Lock()
		m := f.machines["m0001"]
		failed := m != nil && m.Observed == "recovery_required"
		f.mu.Unlock()
		if failed {
			cancel()
		}
	}
	rep, c := runPreserve(t, ctx, f, true, nil)
	if extra := actsAfterFailure(t, f); len(extra) != 0 {
		t.Fatalf("signal path touched the failed machine: %v", extra)
	}
	checkKeptOnly(t, f, "m0001")
	if p, err := ReadPreserved(c.OutputDirectory); err != nil || !p.DrainFinished || len(p.Kept) != 1 {
		t.Fatalf("record: %+v %v", p, err)
	}
	if ch := check(rep, "preserved_on_failure"); ch == nil || ch.Status != "fail" {
		t.Fatalf("preserved check: %+v", ch)
	}
}

func TestPreserveSignalWithoutFailureDrainsAll(t *testing.T) {
	f := newFakeCluster()
	// Suspends hang until the signal, so the signal cancels actions in
	// flight; a cancellation the operator caused keeps nothing.
	f.blockSuspend = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			f.mu.Lock()
			n, blocked := len(f.machines), f.blocked
			f.mu.Unlock()
			if n >= 3 && blocked > 0 {
				cancel()
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	rep, c := runPreserve(t, ctx, f, true, nil)
	f.mu.Lock()
	left := len(f.machines)
	f.mu.Unlock()
	if left != 0 {
		t.Fatalf("a signal alone must not keep machines: %d left", left)
	}
	if _, err := os.Stat(filepath.Join(c.OutputDirectory, PreservedFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no failure, but %s written: %v", PreservedFile, err)
	}
	if ch := check(rep, "preserved_on_failure"); ch == nil || ch.Status != "pass" {
		t.Fatalf("preserved check: %+v", ch)
	}
	var canceled int
	for _, a := range rep.Actions {
		canceled += a.Errors["canceled"]
	}
	if canceled == 0 {
		t.Fatalf("no action was cancelled by the signal: %+v", rep.Actions)
	}
}

func TestPreserveKeepsSnapshotsOfFailedMachine(t *testing.T) {
	f := newFakeCluster()
	f.failSnapshotDelete = true
	rep, c := runPreserve(t, context.Background(), f, true, func(c *Config) {
		c.Workers, c.MaxMachines, c.SessionWorkers = 1, 1, 0
		c.Mix = Mix{Create: 1, Snapshot: 3}
	})
	p, err := ReadPreserved(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if p.Failure.Action != "snapshot_delete" || len(p.Kept) != 1 || len(p.Kept[0].Snapshots) != 1 {
		t.Fatalf("record: %+v", p)
	}
	sid := p.Kept[0].Snapshots[0]
	f.mu.Lock()
	state := f.snapshots[sid]
	machines := len(f.machines)
	f.mu.Unlock()
	if state != "ready" || machines != 1 {
		t.Fatalf("snapshot %s state %q, machines %d", sid, state, machines)
	}
	for _, a := range rep.Actions {
		if a.Action == "drain_snapshot_delete" || a.Action == "drain_delete" {
			t.Fatalf("drain touched the kept machine or snapshot: %+v", rep.Actions)
		}
	}
}

func TestPreserveKeepsSnapshotWhoseCreateFailed(t *testing.T) {
	f := newFakeCluster()
	f.snapshotStuck = true
	_, c := runPreserve(t, context.Background(), f, true, func(c *Config) {
		c.Workers, c.MaxMachines, c.SessionWorkers = 1, 1, 0
		c.Mix = Mix{Create: 1, Snapshot: 1000}
		c.ActionTimeout = Duration{200 * time.Millisecond}
	})
	p, err := ReadPreserved(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if p.Failure.Action != "snapshot_create" || p.Failure.Error != "timeout" || len(p.Kept) != 1 || len(p.Kept[0].Snapshots) != 1 {
		t.Fatalf("record: %+v", p)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if st := f.snapshots[p.Kept[0].Snapshots[0]]; st != "creating" || f.snapDeletes.Load() != 0 {
		t.Fatalf("kept snapshot was deleted: %q, %d delete calls", st, f.snapDeletes.Load())
	}
}

func TestPreserveFailureSeenOnlyAfterSignalKeepsMachine(t *testing.T) {
	f := newFakeCluster()
	// The suspend sends m0001 to recovery_required and the signal arrives
	// before the harness's listing shows it: the wait is cancelled, but the
	// machine had already failed, so it is kept.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.failAct = func(f *fakeCluster, action, machine string) bool {
		if action == "suspend" && machine == "m0001" {
			f.hideBad = 1
			cancel()
			return true
		}
		return false
	}
	rep, c := runPreserve(t, ctx, f, true, func(c *Config) {
		c.Workers, c.MaxMachines, c.SessionWorkers = 1, 1, 0
		c.Mix = Mix{Create: 1, CheckpointCycle: 1000}
	})
	p, err := ReadPreserved(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if p.Failure.Action != "suspend" || p.Failure.Error != "bad_state" || len(p.Kept) != 1 || p.Kept[0].MachineID != "m0001" {
		t.Fatalf("record: %+v", p)
	}
	checkKeptOnly(t, f, "m0001")
	if ch := check(rep, "run_complete"); ch == nil || ch.Status != "fail" {
		t.Fatalf("signalled run must fail run_complete: %+v", ch)
	}
}

func TestPreserveDrainSnapshotFailureKeepsOwner(t *testing.T) {
	f := newFakeCluster()
	// The signal cuts a snapshot cycle, so its snapshot is still tracked at
	// the drain; the drain's delete of it then fails for a platform reason.
	// That failure belongs to the snapshot's machine, which is kept.
	f.snapshotStuck = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.onSnapshot = func() {
		f.failSnapshotDelete = true
		cancel()
	}
	rep, c := runPreserve(t, ctx, f, true, func(c *Config) {
		c.Workers, c.MaxMachines, c.SessionWorkers = 1, 1, 0
		c.Mix = Mix{Create: 1, Snapshot: 1000}
	})
	p, err := ReadPreserved(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if p.Failure.Action != "drain_snapshot_delete" || p.Failure.Machine == "" || len(p.Kept) != 1 || p.Kept[0].MachineID != "m0001" || len(p.Kept[0].Snapshots) != 1 {
		t.Fatalf("record: %+v", p)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.machines["m0001"] == nil {
		t.Fatal("owner of the failed drain snapshot was deleted")
	}
	for _, a := range f.actLog {
		if a == "delete:m0001" {
			t.Fatalf("delete sent to kept machine: %v", f.actLog)
		}
	}
	if ch := check(rep, "drain_complete"); ch == nil || ch.Status != "pass" {
		t.Fatalf("kept snapshot must not count as remaining: %+v", ch)
	}
}

func TestPreserveRealFailureAfterSignalKeepsMachine(t *testing.T) {
	f := newFakeCluster()
	// The signal arrives during m0001's suspend; the resume that follows
	// still runs and fails for a platform reason, which is the run's first
	// failure, so the machine is kept although the run was signalled.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.failAct = func(f *fakeCluster, action, machine string) bool {
		if action == "suspend" && machine == "m0001" {
			cancel()
		}
		return action == "resume" && machine == "m0001" && ctx.Err() != nil
	}
	_, c := runPreserve(t, ctx, f, true, func(c *Config) {
		c.Workers, c.MaxMachines, c.SessionWorkers = 1, 1, 0
		c.Mix = Mix{Create: 1, CheckpointCycle: 1000}
	})
	p, err := ReadPreserved(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Kept) != 1 || p.Kept[0].MachineID != "m0001" {
		t.Fatalf("record: %+v", p)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.machines["m0001"] == nil {
		t.Fatal("machine whose resume failed was deleted")
	}
	for _, a := range f.actLog {
		if a == "delete:m0001" {
			t.Fatalf("delete sent to kept machine: %v", f.actLog)
		}
	}
}

func TestWriteFileAtomicKeepsOldRecordOnFailure(t *testing.T) {
	dir := t.TempDir()
	if err := writeFileAtomic(dir, PreservedFile, []byte("old\n")); err != nil {
		t.Fatal(err)
	}
	defer func(old func(*os.File) error) { syncFile = old }(syncFile)
	syncFile = func(*os.File) error { return errors.New("injected") }
	if err := writeFileAtomic(dir, PreservedFile, []byte("new partial")); err == nil {
		t.Fatal("sync failure not reported")
	}
	b, err := os.ReadFile(filepath.Join(dir, PreservedFile))
	if err != nil || string(b) != "old\n" {
		t.Fatalf("old record replaced: %q %v", b, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temporary file left behind: %v", entries)
	}
	if fi, _ := os.Stat(filepath.Join(dir, PreservedFile)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestPreserveConfigKey(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.json")
	body := `{"origin":"https://cp.example.test","state_directory":"/tmp/s","email":"a@b","password_file":"/tmp/pw","project":"p","template":"t","output_directory":"/tmp/o","duration":"1h","workers":1,"max_machines":1,"mix":{"create":1},"targets":[{"name":"cp","url":"http://127.0.0.1:9464/metrics"}],"preserve_on_failure":true}`
	os.WriteFile(p, []byte(body), 0o600)
	c, err := LoadConfig(p)
	if err != nil || !c.PreserveOnFailure {
		t.Fatalf("preserve_on_failure not loaded: %v %+v", err, c.PreserveOnFailure)
	}
}

// ReadPreserved loads preserved.json from a run directory. Test only: the
// recovery step reads the JSON itself.
func ReadPreserved(dir string) (Preserved, error) {
	var p Preserved
	b, err := os.ReadFile(filepath.Join(dir, PreservedFile))
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(b, &p)
}

func TestPreserveRecordOmitsSnapshotsTheDrainDeleted(t *testing.T) {
	// The drain deletes one snapshot of a machine, then fails to delete its
	// second one, which keeps the machine. The record must list only the
	// snapshot still in place, not the one the drain already deleted.
	f := newFakeCluster()
	ctx := context.Background()
	mid, _, _ := f.Create(ctx)
	f.machines[mid].Observed = "stopped"
	s1, _, err1 := f.CreateSnapshot(ctx, mid)
	s2, _, err2 := f.CreateSnapshot(ctx, mid)
	if err1 != nil || err2 != nil || s1 >= s2 {
		t.Fatalf("snapshots %q %q: %v %v", s1, s2, err1, err2)
	}
	api := refuseOneSnapshot{f, s2}
	r, c := drainRunner(t, api, true, map[string]string{mid: "stopped"}, map[string]string{s1: mid, s2: mid})
	if left := r.drain(ctx); left != 0 {
		t.Fatalf("remaining %d", left)
	}
	if err := r.finishPreserved(); err != nil {
		t.Fatal(err)
	}
	p, err := ReadPreserved(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Kept) != 1 || p.Kept[0].MachineID != mid || strings.Join(p.Kept[0].Snapshots, ",") != s2 || !p.DrainFinished {
		t.Fatalf("record must keep only %s: %+v", s2, p)
	}
	if f.snapshots[s1] != "deleted" || f.snapshots[s2] != "ready" || f.machines[mid] == nil {
		t.Fatalf("cluster: snapshots %v machine %v", f.snapshots, f.machines[mid])
	}
}

// refuseOneSnapshot refuses deletes of one snapshot ID.
type refuseOneSnapshot struct {
	*fakeCluster
	id string
}

func (f refuseOneSnapshot) DeleteSnapshot(ctx context.Context, id string) (string, error) {
	if id == f.id {
		return "", errors.New("refused")
	}
	return f.fakeCluster.DeleteSnapshot(ctx, id)
}

func TestPreserveFailedDrainResumeKeepsMachine(t *testing.T) {
	// The workload never leaves a machine suspended at the drain today, so
	// drive the drain directly: a suspended machine whose drain resume fails
	// is the first failure and must not then be deleted.
	f := newFakeCluster()
	ctx := context.Background()
	mid, _, _ := f.Create(ctx)
	f.machines[mid].Observed = "suspended"
	f.failAct = func(_ *fakeCluster, action, _ string) bool { return action == "resume" }
	r, c := drainRunner(t, f, true, map[string]string{mid: "suspended"}, nil)
	if left := r.drain(ctx); left != 0 {
		t.Fatalf("remaining %d", left)
	}
	if strings.Join(f.actLog, ",") != "resume:"+mid {
		t.Fatalf("acts after the failed drain resume: %v", f.actLog)
	}
	checkKeptOnly(t, f, mid)
	if err := r.finishPreserved(); err != nil {
		t.Fatal(err)
	}
	p, err := ReadPreserved(c.OutputDirectory)
	if err != nil || p.Failure.Action != "drain_resume" || len(p.Kept) != 1 || p.Kept[0].State != "recovery_required" {
		t.Fatalf("record %+v: %v", p, err)
	}
}

// drainRunner returns a runner whose fleet holds the given harness machines
// (ID -> state) and snapshots (ID -> machine ID), ready for a direct drain.
func drainRunner(t *testing.T, api API, preserve bool, machines, snapshots map[string]string) (*Runner, Config) {
	t.Helper()
	c := testConfig(t, Target{Name: "control-plane", URL: "http://127.0.0.1:1/metrics"})
	c.DrainTimeout = Duration{5 * time.Second}
	c.PreserveOnFailure = preserve
	rec, err := OpenRecorder(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rec.Close() })
	r := &Runner{Cfg: c, API: api, Rec: rec}
	if snapshots == nil {
		snapshots = map[string]string{}
	}
	r.fleet = fleet{machines: map[string]*fleetMachine{}, snapshots: snapshots}
	ids := make([]string, 0, len(machines))
	for id := range machines {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		r.fleet.release(r.fleet.addCreated(id), machines[id], false)
	}
	return r, c
}

func TestPreserveKeptMachineIsNeverClaimed(t *testing.T) {
	// A worker that passed its steady check just before the failure must
	// not pick the kept machine for another action.
	f := &fleet{machines: map[string]*fleetMachine{}, snapshots: map[string]string{}}
	m := f.addCreated("m0001")
	f.release(m, "running", false)
	m.kept = true
	if got := f.claim(func(int) int { return 0 }, "running", "stopped", "suspended"); got != nil {
		t.Fatalf("claimed kept machine %s", got.id)
	}
}

func TestPreserveFailedDrainDeleteKeepsAndIsNotRemaining(t *testing.T) {
	// The first failure is a drain delete: its machine is kept, so it is
	// not counted in drain_remaining. A second machine whose delete also
	// fails is not kept (only the first failure keeps) and does count.
	f := newFakeCluster()
	ctx := context.Background()
	a, _, _ := f.Create(ctx)
	b, _, _ := f.Create(ctx)
	f.failAct = func(_ *fakeCluster, action, _ string) bool { return action == "delete" }
	r, c := drainRunner(t, f, true, map[string]string{a: "running", b: "running"}, nil)
	if left := r.drain(ctx); left != 1 {
		t.Fatalf("drain remaining %d, want 1 (the second, unkept failure)", left)
	}
	if err := r.finishPreserved(); err != nil {
		t.Fatal(err)
	}
	p, err := ReadPreserved(c.OutputDirectory)
	if err != nil || p.Failure.Action != "drain_delete" || len(p.Kept) != 1 || p.Kept[0].Label != p.Failure.Machine {
		t.Fatalf("record must name the first failure only: %+v %v", p, err)
	}
	if kept := r.keptLabels(); len(kept) != 1 {
		t.Fatalf("kept labels %v", kept)
	}
}

func TestPreserveOffDrainSnapshotEventHasNoMachine(t *testing.T) {
	// Without the option a failed drain snapshot delete stays machine-less
	// in events.jsonl, as before the option existed.
	f := newFakeCluster()
	ctx := context.Background()
	mid, _, _ := f.Create(ctx)
	f.machines[mid].Observed = "stopped"
	sid, _, _ := f.CreateSnapshot(ctx, mid)
	f.failSnapshotDelete = true
	r, c := drainRunner(t, f, false, map[string]string{mid: "stopped"}, map[string]string{sid: mid})
	if left := r.drain(ctx); left != 1 {
		t.Fatalf("drain remaining %d, want the refused snapshot", left)
	}
	r.Rec.Close()
	evs, err := ReadEvents(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, e := range evs {
		if e.Action == "drain_snapshot_delete" {
			seen = true
			if e.Machine != "" {
				t.Fatalf("default drain snapshot event names a machine: %+v", e)
			}
		}
	}
	if !seen {
		t.Fatalf("no drain_snapshot_delete event: %+v", evs)
	}
	if f.machines[mid] != nil {
		t.Fatal("default drain must still delete the machine")
	}
}

func TestPreserveOffCutWaitStaysCanceled(t *testing.T) {
	// Without the option a wait the signal cuts short is recorded as
	// cancelled, even when the machine had already failed: no extra listing.
	f := newFakeCluster()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.failAct = func(f *fakeCluster, action, machine string) bool {
		if action == "suspend" && machine == "m0001" {
			f.hideBad = 1
			cancel()
			return true
		}
		return false
	}
	rep, _ := runPreserve(t, ctx, f, false, func(c *Config) {
		c.Workers, c.MaxMachines, c.SessionWorkers = 1, 1, 0
		c.Mix = Mix{Create: 1, CheckpointCycle: 1000}
	})
	for _, a := range rep.Actions {
		if a.Action == "suspend" {
			if a.Errors["canceled"] != 1 || a.Errors["bad_state"] != 0 {
				t.Fatalf("default suspend errors %v, want one canceled", a.Errors)
			}
			return
		}
	}
	t.Fatalf("no suspend recorded: %+v", rep.Actions)
}
