package soak

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/metrics"
)

// fakeCluster is an in-memory API whose metrics endpoints reflect its state.
type fakeCluster struct {
	mu        sync.Mutex
	machines  map[string]*MachineState
	snapshots map[string]string
	seq       int
	execs     atomic.Int64
	// leak knobs
	leakFDsPerAction  float64
	leakHoldOnDelete  bool
	failSuspend       bool
	actions           atomic.Int64
	strandedSnapshots int
	// failAct, when it returns true, sends the machine to
	// recovery_required instead of applying action. Called with mu held.
	failAct func(f *fakeCluster, action, machine string) bool
	// failSnapshotDelete refuses snapshot deletes; snapshotStuck leaves new
	// snapshots "creating".
	failSnapshotDelete bool
	snapshotStuck      bool
	// actLog records every Act call as "action:machine".
	actLog []string
	// onAct runs (without mu) before every Act call.
	onAct func(action, machine string)
	// blockSuspend makes suspend wait for ctx and return its error.
	blockSuspend bool
	blocked      int
	// hideBad reports recovery_required machines as "suspending" for this
	// many listings (a listing that predates the failure).
	hideBad int
	// onSnapshot runs (with mu held) when a snapshot is created.
	onSnapshot  func()
	snapDeletes atomic.Int64
	// guests holds each machine's simulated guest state for canary commands;
	// snapshotDisks holds each snapshot's copy of the disk.
	guests        map[string]*fakeGuest
	snapshotDisks map[string]map[string]string
	// onTransition runs (with mu held) after Act or a restore changed a
	// machine, to inject state loss.
	onTransition func(action string, g *fakeGuest)
	// notTmpfs makes ram-plant report a non-tmpfs directory; failDiskPlant
	// makes disk-write fail (an unwritable path or a full disk).
	notTmpfs, failDiskPlant bool
	// failRotate makes rotations (disk-write over an existing marker,
	// ram-write) fail: before their effect, or with rotateLands after the
	// whole command took effect.
	failRotate, rotateLands bool
	// failRestore refuses restores; restores counts admitted ones.
	failRestore bool
	restores    int
	// canaryLog records canary operations as "op:machine".
	canaryLog []string
	// canaryArgs records every canary operation argument.
	canaryArgs []string
}

// fakeGuest is the simulated guest state canary commands act on.
type fakeGuest struct {
	disk map[string]string // path -> content
	ram  map[string]string // tmpfs dir -> canary file content
	pid  map[string]string // tmpfs dir -> token of the process its pid file names
	proc map[string]bool   // live canary process tokens
}

func newGuest() *fakeGuest {
	return &fakeGuest{disk: map[string]string{}, ram: map[string]string{}, pid: map[string]string{}, proc: map[string]bool{}}
}

func newFakeCluster() *fakeCluster {
	return &fakeCluster{machines: map[string]*MachineState{}, snapshots: map[string]string{}, guests: map[string]*fakeGuest{}, snapshotDisks: map[string]map[string]string{}}
}

func (f *fakeCluster) id(prefix string) string {
	f.seq++
	return fmt.Sprintf("%s%04d", prefix, f.seq)
}

func (f *fakeCluster) Create(ctx context.Context) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actions.Add(1)
	id := f.id("m")
	f.machines[id] = &MachineState{ID: id, Observed: "running", Desired: "running"}
	f.guests[id] = newGuest()
	return id, "0123456789abcdef0123456789abcdef", nil
}

func (f *fakeCluster) Act(ctx context.Context, action, machine string) (string, error) {
	if f.onAct != nil {
		f.onAct(action, machine)
	}
	if f.blockSuspend && action == "suspend" {
		f.mu.Lock()
		f.blocked++
		f.mu.Unlock()
		<-ctx.Done()
		return "", ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	op := fmt.Sprintf("op-%d", f.actions.Add(1))
	f.actLog = append(f.actLog, action+":"+machine)
	m := f.machines[machine]
	if m == nil {
		return "", errors.New("not found")
	}
	if f.failAct != nil && f.failAct(f, action, machine) {
		m.Observed = "recovery_required"
		return op, nil
	}
	switch action {
	case "start", "resume":
		m.Observed = "running"
	case "stop":
		m.Observed = "stopped"
		// A cold stop loses RAM and every process.
		if g := f.guests[machine]; g != nil {
			g.ram, g.pid, g.proc = map[string]string{}, map[string]string{}, map[string]bool{}
		}
	case "suspend":
		if f.failSuspend {
			m.Observed = "recovery_required"
		} else {
			m.Observed = "suspended"
		}
	case "delete":
		if !f.leakHoldOnDelete {
			delete(f.machines, machine)
		} else {
			m.Observed = "deleted"
		}
	}
	if g := f.guests[machine]; g != nil && f.onTransition != nil {
		f.onTransition(action, g)
	}
	return op, nil
}

func (f *fakeCluster) RestoreSnapshot(ctx context.Context, snapshot string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRestore {
		return "", "", errors.New("refused")
	}
	if f.snapshots[snapshot] != "ready" {
		return "", "", errors.New("conflict")
	}
	f.restores++
	id := f.id("m")
	f.machines[id] = &MachineState{ID: id, Observed: "running", Desired: "running"}
	g := newGuest()
	for p, c := range f.snapshotDisks[snapshot] {
		g.disk[p] = c
	}
	f.guests[id] = g
	if f.onTransition != nil {
		f.onTransition("restore", g)
	}
	return id, fmt.Sprintf("%032x", f.seq), nil
}

func (f *fakeCluster) CreateSnapshot(ctx context.Context, machine string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.machines[machine] == nil || f.machines[machine].Observed != "stopped" {
		return "", "", errors.New("conflict")
	}
	id := f.id("s")
	f.snapshots[id] = "ready"
	disk := map[string]string{}
	if g := f.guests[machine]; g != nil {
		for p, c := range g.disk {
			disk[p] = c
		}
	}
	f.snapshotDisks[id] = disk
	if f.snapshotStuck {
		f.snapshots[id] = "creating"
	}
	if f.onSnapshot != nil {
		f.onSnapshot()
	}
	return id, fmt.Sprintf("%032x", f.seq), nil
}

func (f *fakeCluster) DeleteSnapshot(ctx context.Context, id string) (string, error) {
	f.snapDeletes.Add(1)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSnapshotDelete {
		return "", errors.New("refused")
	}
	f.snapshots[id] = "deleted"
	return "", nil
}

func (f *fakeCluster) SnapshotState(ctx context.Context, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snapshots[id], nil
}

func (f *fakeCluster) Machines(ctx context.Context) (map[string]MachineState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]MachineState{}
	for k, v := range f.machines {
		out[k] = *v
		if f.hideBad > 0 && v.Observed == "recovery_required" {
			st := *v
			st.Observed = "suspending"
			out[k] = st
		}
	}
	if f.hideBad > 0 {
		f.hideBad--
	}
	return out, nil
}

func (f *fakeCluster) Exec(ctx context.Context, machine string, argv []string, timeout time.Duration) (int, error) {
	f.execs.Add(1)
	if len(argv) < 4 || argv[2] != canaryScript {
		return 0, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.guests[machine]
	if g == nil || f.machines[machine] == nil || f.machines[machine].Observed != "running" {
		return -1, errors.New("machine not running")
	}
	arity := map[string]int{"disk-write": 3, "disk-verify": 5, "ram-plant": 4, "ram-write": 3, "ram-verify": 6}
	ops := argv[4:]
	f.canaryArgs = append(f.canaryArgs, ops...)
	late := false
	for len(ops) > 0 {
		n := arity[ops[0]]
		if n == 0 || len(ops) < n {
			return 2, nil
		}
		op, a := ops[0], ops[1]
		args := ops[2:n]
		ops = ops[n:]
		f.canaryLog = append(f.canaryLog, op+":"+machine)
		switch op {
		case "disk-write":
			_, rotating := g.disk[a]
			if f.failDiskPlant {
				return 1, nil
			}
			if rotating && f.failRotate && !f.rotateLands {
				return 1, nil
			}
			late = late || rotating && f.failRotate
			g.disk[a] = args[0]
		case "disk-verify":
			c, ok := g.disk[a]
			if !ok {
				return exitDiskMissing, nil
			}
			if !fakeSame(c, args[1], args[2]) {
				if fakeOlder(c, args[0]) {
					return exitDiskRolledBack, nil
				}
				return exitDiskChanged, nil
			}
		case "ram-plant":
			if f.notTmpfs {
				return exitNotTmpfs, nil
			}
			g.ram[a], g.proc[args[0]], g.pid[a] = args[1], true, args[0]
		case "ram-write":
			if _, ok := g.pid[a]; !ok {
				return 1, nil
			}
			if f.failRotate && !f.rotateLands {
				return 1, nil
			}
			late = late || f.failRotate
			g.ram[a] = args[0]
		case "ram-verify":
			c, ok := g.ram[a]
			switch {
			case !ok:
				return exitRAMMissing, nil
			case !fakeSame(c, args[1], args[2]) && fakeOlder(c, args[0]):
				return exitRAMRolledBack, nil
			case !fakeSame(c, args[1], args[2]):
				return exitRAMChanged, nil
			case g.pid[a] != args[3] || !g.proc[args[3]]:
				return exitRAMProcessLost, nil
			}
		}
	}
	if late {
		// The rotation took effect, but the command failed afterwards
		// (for example a transport error).
		return 1, nil
	}
	return 0, nil
}

// fakeSame and fakeOlder mirror the canary script's checks.
func fakeSame(content, sha, alt string) bool {
	sum := sha256.Sum256([]byte(content))
	h := hex.EncodeToString(sum[:])
	return h == sha || h == alt
}

func fakeOlder(content, gen string) bool {
	head, _, ok := strings.Cut(content, "-")
	if !ok || !strings.HasPrefix(head, "g") {
		return false
	}
	have, err := strconv.ParseUint(head[1:], 10, 64)
	want, err2 := strconv.ParseUint(gen, 10, 64)
	return err == nil && err2 == nil && have < want
}

// exposition renders CP-like metrics from the fake state.
func (f *fakeCluster) cpMetrics() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	reserved, running, holds := 0, 0, 0
	for _, m := range f.machines {
		reserved++
		if m.Observed == "running" {
			running++
		}
	}
	for _, s := range f.snapshots {
		if s == "ready" {
			holds++
		}
	}
	r := metrics.NewRegistry(64)
	g := func(name string, labels []string, values []string, v float64) {
		vec, err := r.NewGauge(metrics.Opts{Name: name, Help: "h", Labels: labels})
		if err != nil {
			vec = nil
		}
		if vec != nil {
			vec.With(values...).Set(v)
		}
	}
	g("shapebox_capacity_reserved_machines", nil, nil, float64(reserved))
	g("shapebox_machines", []string{"state"}, []string{"running"}, float64(running))
	for _, name := range []string{"shapebox_storage_holds", "shapebox_storage_holds_disk_mib"} {
		vec := r.MustGauge(metrics.Opts{Name: name, Help: "h", Labels: []string{"kind"}, MaxSeries: len(machines.HoldKinds)})
		for _, kind := range machines.HoldKinds {
			value := 0
			switch kind {
			case "machine":
				value = reserved
			case "snapshot":
				value = holds
			}
			vec.With(kind).Set(float64(value))
		}
	}
	g("shapebox_process_open_fds", nil, nil, 20+f.leakFDsPerAction*float64(f.actions.Load()))
	g("shapebox_go_goroutines", nil, nil, 30)
	g("shapebox_process_resident_memory_bytes", nil, nil, 1048576)
	g("shapebox_go_gc_pause_p99_seconds", nil, nil, 0)
	h := r.MustHistogram(metrics.Opts{Name: "shapebox_operation_step_duration_seconds", Help: "h", Labels: []string{"op_class", "step", "outcome"}}, []float64{1, 10, 60})
	for i := int64(0); i < f.actions.Load(); i++ {
		h.With("create", "total", "succeeded").Observe(5)
	}
	var b strings.Builder
	r.WriteTo(&b)
	return b.String()
}

func testConfig(t *testing.T, targets ...Target) Config {
	t.Helper()
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	os.WriteFile(pw, []byte("x"), 0o600)
	c := Config{Origin: "https://cp.example.test", StateDirectory: filepath.Join(dir, "state"), Email: "soak@example.test", PasswordFile: pw, Project: "p1", Template: "t1",
		OutputDirectory: filepath.Join(dir, "run"), Duration: Duration{300 * time.Millisecond}, Workers: 3, MaxMachines: 4, SessionWorkers: 2,
		ThinkTime: Duration{time.Millisecond}, PollInterval: Duration{time.Second}, SampleInterval: Duration{time.Second}, Settle: Duration{time.Millisecond},
		Mix: Mix{Create: 3, StopStart: 2, Delete: 2, Snapshot: 1, CheckpointCycle: 1, StoragePressure: 1}, Targets: targets}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	// Tests run sub-second loops; Validate's 1s minimums apply to real runs.
	c.PollInterval, c.SampleInterval = Duration{5 * time.Millisecond}, Duration{50 * time.Millisecond}
	return c
}

func runFake(t *testing.T, f *fakeCluster, mutate func(*Config)) Report {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(f.cpMetrics()))
	}))
	defer srv.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	down.Close()
	c := testConfig(t, Target{Name: "control-plane", URL: srv.URL + "/metrics"})
	if mutate != nil {
		mutate(&c)
	}
	rec, err := OpenRecorder(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Cfg: c, API: f, Rec: rec, Scraper: NewScraper(c.KeepBucketsFor)}
	rep, err := r.Run(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	// The report is reproducible from recorded files alone.
	again, err := BuildReport(c.OutputDirectory)
	if err != nil || again.Pass != rep.Pass || len(again.Checks) != len(rep.Checks) {
		t.Fatalf("report not reproducible: %v", err)
	}
	for _, name := range []string{ReportJSON, ReportMD, SamplesFile, EventsFile, RunFile} {
		if _, err := os.Stat(filepath.Join(c.OutputDirectory, name)); err != nil {
			t.Fatalf("missing %s", name)
		}
	}
	return rep
}

func check(rep Report, name string) *Check {
	for i := range rep.Checks {
		if rep.Checks[i].Name == name {
			return &rep.Checks[i]
		}
	}
	return nil
}

func TestCleanRunPassesAndDrains(t *testing.T) {
	f := newFakeCluster()
	rep := runFake(t, f, nil)
	if !rep.Pass {
		t.Fatalf("clean run failed:\n%s", Markdown(rep))
	}
	if len(f.machines) != 0 {
		t.Fatalf("drain left %d machines", len(f.machines))
	}
	if f.execs.Load() == 0 {
		t.Fatal("no sessions or storage pressure executed")
	}
	// The mix deletes machines in the steady phase too, so the fleet can be
	// empty when it ends and the drain then has nothing to delete (TST-144).
	// Every machine the steady phase left must still be drained, exactly once.
	created, deleted := cleanCount(t, rep, "create"), cleanCount(t, rep, "delete")
	if created == 0 {
		t.Fatalf("action create never ran: %+v", rep.Actions)
	}
	if drained := cleanCount(t, rep, "drain_delete"); drained != created-deleted {
		t.Fatalf("drain deleted %d machines, the steady phase left %d (created %d, deleted %d): %+v", drained, created-deleted, created, deleted, rep.Actions)
	}
	var step *LatencyStats
	for i := range rep.Latencies {
		if rep.Latencies[i].Family == "shapebox_operation_step_duration_seconds" {
			step = &rep.Latencies[i]
		}
	}
	if step == nil || step.P50 != 10 || step.Mean != 5 {
		t.Fatalf("server latency summary wrong: %+v", rep.Latencies)
	}
	md := Markdown(rep)
	if !strings.Contains(md, "PASS") || strings.Contains(md, "0123456789abcdef0123456789abcdef") {
		t.Fatalf("markdown must carry verdict and no operation IDs:\n%s", md)
	}
}

// TestCleanRunDrainsLeftMachines is the deterministic half of
// TestCleanRunPassesAndDrains (TST-144): without steady deletes nothing
// removes a machine before the drain, and each worker's first action creates
// one (other actions fall back to create on an empty fleet), so the drain
// must delete every created machine.
func TestCleanRunDrainsLeftMachines(t *testing.T) {
	f := newFakeCluster()
	rep := runFake(t, f, func(c *Config) {
		// Without steady deletes, snapshots can strand every slot in
		// stopped before pressure or checkpoint work gets a turn.
		c.Mix = Mix{Create: 3, StopStart: 2, CheckpointCycle: 1, StoragePressure: 1}
	})
	if !rep.Pass {
		t.Fatalf("clean run failed:\n%s", Markdown(rep))
	}
	if len(f.machines) != 0 {
		t.Fatalf("drain left %d machines", len(f.machines))
	}
	created := cleanCount(t, rep, "create")
	if created == 0 {
		t.Fatalf("action create never ran: %+v", rep.Actions)
	}
	if drained := cleanCount(t, rep, "drain_delete"); drained != created {
		t.Fatalf("drain deleted %d of %d created machines: %+v", drained, created, rep.Actions)
	}
}

// cleanCount returns how often action ran in rep; it fails the test if any
// of those runs failed.
func cleanCount(t *testing.T, rep Report, action string) int {
	t.Helper()
	for _, a := range rep.Actions {
		if a.Action == action {
			if a.Failures != 0 {
				t.Fatalf("action %s failed %d times: %+v", action, a.Failures, rep.Actions)
			}
			return a.Count
		}
	}
	return 0
}

func TestLeaksAndFailuresFailTheRun(t *testing.T) {
	f := newFakeCluster()
	f.leakFDsPerAction = 5
	f.leakHoldOnDelete = true
	f.failSuspend = true
	rep := runFake(t, f, func(c *Config) {
		c.Mix = Mix{Create: 2, CheckpointCycle: 3, Delete: 1}
		c.DrainTimeout = Duration{200 * time.Millisecond}
	})
	if rep.Pass {
		t.Fatalf("leaking run passed:\n%s", Markdown(rep))
	}
	for _, name := range []string{"open_fds", "reserved_machines", "action_failure_ratio"} {
		c := check(rep, name)
		if c == nil || c.Status != "fail" {
			t.Fatalf("check %s should fail: %+v\n%s", name, c, Markdown(rep))
		}
	}
}

func TestScrapeFailuresAreCategorised(t *testing.T) {
	dir := t.TempDir()
	s := NewScraper(nil)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := down.URL
	down.Close()
	if got := s.Scrape(context.Background(), Target{Name: "x", URL: url}, PhaseSteady); got.OK || got.Error != "unreachable" {
		t.Fatalf("%+v", got)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("not metrics {\n")) }))
	defer bad.Close()
	if got := s.Scrape(context.Background(), Target{Name: "x", URL: bad.URL}, PhaseSteady); got.OK || got.Error != "parse" {
		t.Fatalf("%+v", got)
	}
	// Buckets are kept only for configured families.
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("a_bucket{le=\"1\"} 1\nb_bucket{le=\"1\"} 1\nb_count 1\nc NaN\n"))
	}))
	defer ok.Close()
	got := NewScraper([]string{"a"}).Scrape(context.Background(), Target{Name: "x", URL: ok.URL}, PhaseSteady)
	if _, has := got.Values[`a_bucket{le="1"}`]; !has || len(got.Values) != 2 {
		t.Fatalf("bucket filtering: %v", got.Values)
	}
	// A truncated trailing line from a killed run is tolerated.
	rec, err := OpenRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec.Sample(got)
	rec.Close()
	fh, _ := os.OpenFile(filepath.Join(dir, SamplesFile), os.O_APPEND|os.O_WRONLY, 0)
	fh.WriteString(`{"t":"2026-`)
	fh.Close()
	if samples, err := ReadSamples(dir); err != nil || len(samples) != 1 {
		t.Fatalf("truncated tail: %v %d", err, len(samples))
	}
	if _, err := OpenRecorder(dir); err == nil {
		t.Fatal("recorder must refuse an existing run directory")
	}
}

func TestConfigValidation(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, fmt.Sprintf("c%d.json", time.Now().UnixNano()))
		os.WriteFile(p, []byte(body), 0o600)
		return p
	}
	good := `{"origin":"https://cp.example.test","state_directory":"/tmp/s","email":"a@b","password_file":"/tmp/pw","project":"p","template":"t","output_directory":"/tmp/o","duration":"1h","workers":2,"max_machines":4,"mix":{"create":1},"targets":[{"name":"cp","url":"http://127.0.0.1:9464/metrics"}]}`
	c, err := LoadConfig(write(good))
	if err != nil {
		t.Fatal(err)
	}
	if c.SampleInterval.Duration != time.Minute || c.Tolerances.OpenFDs != 16 || len(c.KeepBucketsFor) == 0 {
		t.Fatalf("defaults not applied: %+v", c)
	}
	for _, bad := range []string{
		strings.Replace(good, `"duration":"1h"`, `"duration":3600`, 1),
		strings.Replace(good, `"mix":{"create":1}`, `"mix":{"create":0}`, 1),
		strings.Replace(good, `https://cp.example.test`, `http://cp.example.test`, 1),
		strings.Replace(good, `"workers":2`, `"workers":2,"unknown":1`, 1),
		strings.Replace(good, `http://127.0.0.1:9464/metrics`, `http://user:pw@127.0.0.1:9464/metrics`, 1),
		strings.Replace(good, `"project":"p"`, `"project":"../p"`, 1),
	} {
		if _, err := LoadConfig(write(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestParseKeyAndSlope(t *testing.T) {
	s := parseKey(`x_bucket{a="q\"b",le="+Inf"}`)
	if s.name != "x_bucket" || s.labels["a"] != `q"b` || s.labels["le"] != "+Inf" {
		t.Fatalf("%+v", s)
	}
	if v := slope([]float64{0, 1, 2}, []float64{1, 3, 5}); v != 2 {
		t.Fatal(v)
	}
}

func TestInterruptedRunStillDrainsAndFails(t *testing.T) {
	f := newFakeCluster()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(f.cpMetrics()))
	}))
	defer srv.Close()
	c := testConfig(t, Target{Name: "control-plane", URL: srv.URL + "/metrics"})
	c.Duration = Duration{time.Hour}
	c.Mix = Mix{Create: 1}
	rec, err := OpenRecorder(c.OutputDirectory)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// Interrupt once the steady phase has created machines.
		for {
			f.mu.Lock()
			n := len(f.machines)
			f.mu.Unlock()
			if n >= 2 {
				cancel()
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	r := &Runner{Cfg: c, API: f, Rec: rec, Scraper: NewScraper(c.KeepBucketsFor)}
	rep, err := r.Run(ctx, "interrupted")
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	left := len(f.machines)
	f.mu.Unlock()
	if left != 0 {
		t.Fatalf("interrupted run left %d machines", left)
	}
	if rep.Pass {
		t.Fatalf("interrupted run passed:\n%s", Markdown(rep))
	}
	if c := check(rep, "run_complete"); c == nil || c.Status != "fail" {
		t.Fatalf("run_complete must fail: %+v", c)
	}
	if c := check(rep, "drain_complete"); c == nil || c.Status != "pass" {
		t.Fatalf("drain must complete after interruption: %+v", c)
	}
	if rep.Samples[PhaseFinal] == 0 {
		t.Fatal("final sample skipped after interruption")
	}
}

func TestMissingLeakEvidenceFails(t *testing.T) {
	now := time.Now().UTC()
	info := RunInfo{RunID: "r", Started: now, Tolerances: Tolerances{OpenFDs: 1, Goroutines: 1, ActionFailure: 0.5, ScrapeFailure: 0.5}}
	events := []Event{{Time: now, Phase: PhaseSteady, Action: "create", Outcome: "success", Seconds: 1}}
	cp := withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 0})
	sample := func(target, phase string, ok bool, v map[string]float64) Sample {
		return Sample{Time: now, Target: target, Phase: phase, OK: ok, Values: v}
	}
	// Every phase recorded and scrape failures within tolerance, but the
	// final scrape failed: no leak can be ruled out.
	rep := Evaluate(info, []Sample{sample("cp", PhaseBaseline, true, cp), sample("cp", PhaseSteady, true, cp), sample("cp", PhaseSteady, true, cp), sample("cp", PhaseFinal, false, nil)}, events)
	if c := check(rep, "leak_checks"); rep.Pass || c == nil || c.Status != "fail" {
		t.Fatalf("missing final sample must fail: %+v\n%s", c, Markdown(rep))
	}
	// A run whose targets never export control-plane accounting cannot pass.
	node := map[string]float64{"shapebox_process_open_fds": 10}
	rep = Evaluate(info, []Sample{sample("node", PhaseBaseline, true, node), sample("node", PhaseSteady, true, node), sample("node", PhaseFinal, true, node)}, events)
	if c := check(rep, "control_plane_accounting"); rep.Pass || c == nil || c.Status != "fail" {
		t.Fatalf("missing accounting must fail: %+v\n%s", c, Markdown(rep))
	}
	rep = Evaluate(info, []Sample{sample("cp", PhaseBaseline, true, cp), sample("cp", PhaseSteady, true, cp), sample("cp", PhaseFinal, true, cp)}, events)
	if !rep.Pass {
		t.Fatalf("clean evidence must pass:\n%s", Markdown(rep))
	}
}

// TST-007: guest exec refuses TimeoutMS above 30000 before transmitting, so
// the default must fit and a larger configured value must be refused.
func TestExecTimeoutFitsGuestExecBound(t *testing.T) {
	good := Config{Origin: "https://cp.example.test", StateDirectory: "/tmp/s", Email: "a@b", PasswordFile: "/tmp/pw", Project: "p", Template: "t", OutputDirectory: "/tmp/o", Duration: Duration{time.Hour}, Workers: 1, MaxMachines: 1, Mix: Mix{Create: 1}, Targets: []Target{{Name: "cp", URL: "http://127.0.0.1:9464/metrics"}}}
	c := good
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.ExecTimeout.Duration != 30*time.Second {
		t.Fatalf("default exec timeout %s", c.ExecTimeout.Duration)
	}
	cmd := guestexec.Command{Argv: []string{"/bin/sh"}, Env: []string{}, Cwd: "/", TimeoutMS: int(c.ExecTimeout.Duration / time.Millisecond), MaxOutputBytes: 4096}
	if cmd.TimeoutMS < 1 || cmd.TimeoutMS > 30000 {
		t.Fatalf("default exec timeout %d ms outside the guest exec bound", cmd.TimeoutMS)
	}
	for _, d := range []time.Duration{30*time.Second + time.Millisecond, 2 * time.Minute, -time.Second, time.Microsecond} {
		c := good
		c.ExecTimeout = Duration{d}
		if err := c.Validate(); err == nil {
			t.Fatalf("accepted exec_timeout %s", d)
		}
	}
	c = good
	c.ExecTimeout = Duration{30 * time.Second}
	if err := c.Validate(); err != nil {
		t.Fatalf("refused the 30s bound: %v", err)
	}
}

// TST-008: the admission route answers {"exec": record, "replayed": bool}.
func TestExecAdmissionEnvelopeDecoded(t *testing.T) {
	rec := machines.ExecRecord{ID: "e1", Status: "pending"}
	for _, replayed := range []bool{false, true} {
		raw, err := json.Marshal(map[string]any{"exec": rec, "replayed": replayed})
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeExecAdmission(raw)
		if err != nil || got.ID != "e1" || got.Status != "pending" {
			t.Fatalf("envelope not decoded: %+v %v", got, err)
		}
	}
	bare, _ := json.Marshal(rec)
	for _, bad := range [][]byte{bare, []byte(`{"exec":null,"replayed":false}`), []byte(`{"exec":{"status":"pending"}}`), []byte(`not json`)} {
		if _, err := decodeExecAdmission(bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

// TST-010: a series absent from the baseline is zero, so an idle baseline
// still catches operations left pending or running at the end.
func TestLeakAfterIdleBaselineFails(t *testing.T) {
	now := time.Now().UTC()
	info := RunInfo{RunID: "r", Started: now, Tolerances: Tolerances{OpenFDs: 1, Goroutines: 1, ActionFailure: 0.5, ScrapeFailure: 0.5}}
	events := []Event{{Time: now, Phase: PhaseSteady, Action: "create", Outcome: "success", Seconds: 1}}
	sample := func(phase string, v map[string]float64) Sample {
		return Sample{Time: now, Target: "cp", Phase: phase, OK: true, Values: withProcessGauges(v)}
	}
	idle := map[string]float64{"shapebox_capacity_reserved_machines": 0, `shapebox_operations{status="succeeded",type="create"}`: 3}
	leaked := map[string]float64{"shapebox_capacity_reserved_machines": 0, `shapebox_operations{status="succeeded",type="create"}`: 5, `shapebox_operations{status="running",type="create"}`: 1, `shapebox_sessions_active{kind="terminal"}`: 2}
	rep := Evaluate(info, []Sample{sample(PhaseBaseline, idle), sample(PhaseSteady, idle), sample(PhaseFinal, leaked)}, events)
	for _, name := range []string{"active_operations", "active_sessions"} {
		if c := check(rep, name); rep.Pass || c == nil || c.Status != "fail" || c.Baseline != 0 {
			t.Fatalf("%s leak after idle baseline not caught: %+v\n%s", name, c, Markdown(rep))
		}
	}
	// Work that was active at baseline and finished drops its series: pass.
	busy := map[string]float64{"shapebox_capacity_reserved_machines": 0, `shapebox_operations{status="running",type="create"}`: 1}
	rep = Evaluate(info, []Sample{sample(PhaseBaseline, busy), sample(PhaseSteady, idle), sample(PhaseFinal, idle)}, events)
	if c := check(rep, "active_operations"); !rep.Pass || c == nil || c.Status != "pass" || c.Final != 0 {
		t.Fatalf("drained operations must pass: %+v\n%s", c, Markdown(rep))
	}
	// A series no sample exports is not checked on this target.
	if c := check(rep, "open_streams"); c != nil {
		t.Fatalf("unexported series checked: %+v", c)
	}
}
