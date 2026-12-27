package soak

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/streamdriver"
)

var t0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// fakeRun is a recorded run for Combine; minutes are offsets from t0.
type fakeRun struct {
	explicitStreamEvents    bool
	explicitDrain           bool
	sessions                int
	id                      string
	started, steady, drain  int
	baseline                []int // baseline sample minutes
	baselineReserved        float64
	final                   []int
	finalReserved           float64
	tol                     Tolerances
	interrupted, preserved  bool
	drainRemaining          int
	events                  []Event
	streamKinds             []string
	streams                 []StreamRecord // nil when the mix did not request streams
	canary                  bool
	publication             bool
	pressure, checkpoint    bool
	snapshot                bool
	finished                int
	failedFinal, noFinished bool
	// badFinal marks final samples (by minute) whose scrape failed.
	badFinal     map[int]bool
	sampleValues func(map[string]float64)
}

func at(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }

func writeRun(t *testing.T, r fakeRun) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), r.id)
	rec, err := OpenRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	cp := func(v float64) map[string]float64 {
		values := withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": v})
		if r.sampleValues != nil {
			r.sampleValues(values)
		}
		return values
	}
	for _, m := range r.baseline {
		rec.Sample(Sample{Time: at(m), Target: "cp", Phase: PhaseBaseline, OK: true, Values: cp(r.baselineReserved)})
	}
	rec.Sample(Sample{Time: at(r.steady), Target: "cp", Phase: PhaseSteady, OK: true, Values: cp(5)})
	for _, m := range r.final {
		s := Sample{Time: at(m), Target: "cp", Phase: PhaseFinal}
		if r.failedFinal || r.badFinal[m] {
			s.Error = "unreachable"
		} else {
			s.OK, s.Values = true, cp(r.finalReserved)
		}
		rec.Sample(s)
	}
	ev := r.events
	if ev == nil {
		ev = []Event{{Time: at(r.steady), Phase: PhaseSteady, Action: "create", Machine: "m00001", Outcome: "success", Seconds: 1}}
	}
	if !r.explicitStreamEvents {
		for _, s := range r.streams {
			e := Event{Time: s.Time, Phase: s.Phase, Worker: s.Worker, Machine: s.Machine, Action: "stream_" + string(s.Kind), Outcome: "success"}
			if s.Error != "" {
				e.Outcome, e.Error = "failure", "stream_"+s.Error
			}
			ev = append(ev, e)
		}
	}
	// Synthetic workload fixtures omit the independent cleanup phase.
	// Drain tests supply their own rows, including intentional omissions.
	labels := map[string]bool{}
	for _, e := range ev {
		rec.Event(e)
		if !r.explicitDrain && e.Phase == PhaseSteady && validMachineLabel(e.Machine) {
			if e.Action == "delete" && e.Outcome == "success" {
				delete(labels, e.Machine)
			} else {
				labels[e.Machine] = true
			}
		}
	}
	for label := range labels {
		rec.Event(Event{Time: at(r.drain), Phase: PhaseDrain, Machine: label, Action: "drain_delete", Outcome: "success"})
	}
	for _, stream := range r.streams {
		if err := rec.Stream(stream); err != nil {
			t.Fatal(err)
		}
	}
	rec.Close()
	tol := r.tol
	if tol == (Tolerances{}) {
		tol = Tolerances{OpenFDs: 1, Goroutines: 1, ActionFailure: 0.5, ScrapeFailure: 0.5}
	}
	info := RunInfo{RunID: r.id, Duration: Duration{at(r.drain).Sub(at(r.steady))}, Targets: []string{"cp"}, Started: at(r.started), SteadyStart: at(r.steady), DrainStart: at(r.drain), Tolerances: tol, Interrupted: r.interrupted, DrainRemaining: r.drainRemaining}
	info.SessionWorkers = r.sessions
	info.StateCanary = r.canary
	if r.checkpoint || r.pressure {
		info.Workers = 2
	}
	if r.checkpoint {
		info.Mix.CheckpointCycle = 1
	}
	if r.pressure {
		info.Mix.StoragePressure = 1
	}
	if r.snapshot {
		info.MaxMachines = 3
		info.Mix.Snapshot = 1
		info.Workers = 3
	}
	if r.publication {
		info.Mix.PublicationRestore = 1
	}
	if r.streams != nil {
		info.Mix.Stream = 1
		info.Workers = 2
		if r.streamKinds != nil {
			info.Stream = &StreamConfig{Kinds: r.streamKinds}
		}
	}
	if r.steady < 0 {
		info.SteadyStart = time.Time{}
	}
	if !r.noFinished {
		info.Finished = at(r.finished)
	}
	if r.preserved {
		info.PreserveOnFailure, info.PreservedFailure, info.Preserved = true, true, []string{"m00002"}
	}
	b, _ := json.Marshal(info)
	os.WriteFile(filepath.Join(dir, RunFile), b, 0o600)
	return dir
}

// overlapping runs: A starts first; B starts during A's steady phase and
// drains last. A's final sample sees B's machines; B's baseline sees A's.
func overlapping() (fakeRun, fakeRun) {
	a := fakeRun{id: "A", started: 0, baseline: []int{0, 1}, baselineReserved: 1, steady: 2, drain: 10, final: []int{12}, finalReserved: 3, finished: 12}
	b := fakeRun{id: "B", started: 3, baseline: []int{3, 4}, baselineReserved: 0, steady: 5, drain: 14, final: []int{16}, finalReserved: 1, finished: 16}
	return a, b
}

func TestCombineJudgesAcrossRuns(t *testing.T) {
	a, b := overlapping()
	da, db := writeRun(t, a), writeRun(t, b)
	// Alone, each run's leak check is wrong in a different direction.
	ra, _ := BuildReport(da)
	if c := check(ra, "reserved_machines"); c.Status != "fail" {
		t.Fatalf("A alone: %+v", c)
	}
	rb, _ := BuildReport(db)
	if c := check(rb, "reserved_machines"); c.Status != "fail" {
		t.Fatalf("B alone: %+v", c)
	}
	// Combined: A's baseline (before any steady start) against B's final
	// (after every drain): 1 -> 1, no leak. Input order does not matter.
	for _, dirs := range [][]string{{da, db}, {db, da}} {
		rep, err := Combine(dirs)
		if err != nil {
			t.Fatal(err)
		}
		c := check(rep, "reserved_machines")
		if !rep.Pass || c.Status != "pass" || c.Baseline != 1 || c.Final != 1 {
			t.Fatalf("combined: %+v\n%s", c, Markdown(rep))
		}
		w := check(rep, "combined_window")
		if w.Status != "pass" || !strings.Contains(w.Detail, "2 runs; baseline <= 2026-11-30T12:02:00Z; final >= 2026-11-30T12:16:00Z") {
			t.Fatalf("window %+v", w)
		}
		if strings.Join(rep.Runs, ",") != "A,B" || rep.RunID != "combined" || !rep.Started.Equal(at(0)) || !rep.Finished.Equal(at(16)) || rep.SteadySeconds != 12*60 {
			t.Fatalf("header %+v", rep)
		}
		if rep.Samples[PhaseBaseline] != 4 || rep.Samples[PhaseFinal] != 2 {
			t.Fatalf("phases %v", rep.Samples)
		}
		if md := Markdown(rep); !strings.Contains(md, "Combined runs: A, B") {
			t.Fatalf("markdown:\n%s", md)
		}
	}
	// A real leak across runs still fails.
	b.finalReserved = 2
	rep, err := Combine([]string{da, writeRun(t, b)})
	if c := check(rep, "reserved_machines"); err != nil || rep.Pass || c.Status != "fail" || c.Final != 2 {
		t.Fatalf("leak: %+v %v", c, err)
	}
}

func TestCombineChoosesWindowSamples(t *testing.T) {
	a, b := overlapping()
	// B's final is taken before A drained: no final sample covers every
	// drain, so there is no evidence.
	b.final, b.finished = []int{9}, 9
	a.final, a.finished, a.finalReserved = []int{12}, 12, 1
	rep, err := Combine([]string{writeRun(t, a), writeRun(t, b)})
	if err != nil {
		t.Fatal(err)
	}
	// The latest first-final is A's (12): A's own final qualifies.
	if c := check(rep, "reserved_machines"); c.Status != "pass" || c.Final != 1 {
		t.Fatalf("final choice: %+v", c)
	}
	// Baselines after the first steady start do not count; with A's
	// baseline failed there is none.
	a, b = overlapping()
	a.baseline = nil
	rep, _ = Combine([]string{writeRun(t, a), writeRun(t, b)})
	if c := check(rep, "leak_checks"); rep.Pass || c == nil || c.Status != "fail" {
		t.Fatalf("no baseline before the first steady start: %+v", c)
	}
	// A baseline exactly at the first steady start counts; a final exactly
	// at the last first-final counts.
	a, b = overlapping()
	a.baseline = []int{2}
	rep, _ = Combine([]string{writeRun(t, a), writeRun(t, b)})
	if c := check(rep, "reserved_machines"); !rep.Pass || c.Baseline != 1 {
		t.Fatalf("boundary baseline: %+v\n%s", c, Markdown(rep))
	}
	// Several finals: the last one is judged.
	a, b = overlapping()
	b.final, b.finished = []int{16, 17}, 17
	rep, _ = Combine([]string{writeRun(t, a), writeRun(t, b)})
	if !rep.Pass {
		t.Fatalf("two finals:\n%s", Markdown(rep))
	}
	// The window starts at each run's first final sample, whether or not
	// that scrape succeeded: A's later failed final does not move it.
	a, b = overlapping()
	a.final, a.badFinal, a.finished = []int{12, 20}, map[int]bool{20: true}, 20
	rep, _ = Combine([]string{writeRun(t, a), writeRun(t, b)})
	if c := check(rep, "reserved_machines"); !rep.Pass || c == nil || c.Final != 1 {
		t.Fatalf("failed later final: %+v\n%s", c, Markdown(rep))
	}
	// A failed final scrape is no evidence.
	a, b = overlapping()
	b.failedFinal = true
	rep, _ = Combine([]string{writeRun(t, a), writeRun(t, b)})
	if c := check(rep, "leak_checks"); rep.Pass || c == nil {
		t.Fatalf("failed final scrape: %+v", c)
	}
}

func TestCombineWindowProblems(t *testing.T) {
	a, b := overlapping()
	b.final, b.noFinished = nil, true
	rep, err := Combine([]string{writeRun(t, a), writeRun(t, b)})
	if err != nil {
		t.Fatal(err)
	}
	w := check(rep, "combined_window")
	if rep.Pass || w.Status != "fail" || !strings.Contains(w.Detail, "B: no final sample") {
		t.Fatalf("unfinished run: %+v", w)
	}
	if c := check(rep, "leak_checks"); c == nil || c.Status != "fail" {
		t.Fatalf("leak checks must fail without a window: %+v", c)
	}
	a, b = overlapping()
	a.steady = -1
	rep, _ = Combine([]string{writeRun(t, a), writeRun(t, b)})
	if w := check(rep, "combined_window"); rep.Pass || w.Status != "fail" || !strings.Contains(w.Detail, "A: no steady start") {
		t.Fatalf("no steady start: %+v", w)
	}
}

func TestCombineRunLevelChecks(t *testing.T) {
	a, b := overlapping()
	a.drainRemaining, b.drainRemaining = 1, 2
	b.interrupted, b.preserved = true, true
	a.events = []Event{{Time: at(3), Phase: PhaseSteady, Action: "create", Machine: "m00001", Outcome: "success"}, {Time: at(4), Phase: PhaseSteady, Action: "create", Outcome: "failure", Error: "timeout"}}
	b.events = []Event{{Time: at(6), Phase: PhaseSteady, Action: "create", Outcome: "failure", Error: "timeout"}, {Time: at(15), Phase: PhaseDrain, Action: "drain_delete", Outcome: "failure"}}
	rep, err := Combine([]string{writeRun(t, a), writeRun(t, b)})
	if err != nil {
		t.Fatal(err)
	}
	if c := check(rep, "drain_complete"); c.Status != "fail" || c.Final != 3 {
		t.Fatalf("drain %+v", c)
	}
	if c := check(rep, "run_complete"); c == nil || c.Status != "fail" {
		t.Fatalf("interrupted %+v", c)
	}
	if c := check(rep, "preserved_on_failure"); c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "B/m00002") {
		t.Fatalf("preserved %+v", c)
	}
	if c := check(rep, "action_failure_ratio"); c.Final != 2.0/3 {
		t.Fatalf("ratio over both runs, drain excluded: %+v", c)
	}
	if c := check(rep, "state_loss"); c.Status != "skipped" {
		t.Fatalf("state_loss %+v", c)
	}
	// Canary events of every run are judged together.
	a, b = overlapping()
	a.events = []Event{{Time: at(3), Action: ActionCanaryVerify, Outcome: "success", Step: "stop_start"}}
	b.events = []Event{{Time: at(6), Action: ActionCanaryVerify, Outcome: "failure", Error: "state_ram_missing", Step: "checkpoint_cycle"}}
	da, db := writeRun(t, a), writeRun(t, b)
	for _, d := range []string{da, db} {
		var info RunInfo
		raw, _ := os.ReadFile(filepath.Join(d, RunFile))
		json.Unmarshal(raw, &info)
		// Only the earlier run had canaries: the combined run still does.
		info.StateCanary = d == da
		raw, _ = json.Marshal(info)
		os.WriteFile(filepath.Join(d, RunFile), raw, 0o600)
	}
	rep, _ = Combine([]string{da, db})
	if c := check(rep, "state_loss"); c.Status != "fail" || rep.StateLoss.Verified != 1 || rep.StateLoss.ByKind[StateRAMMissing] != 1 {
		t.Fatalf("combined canaries %+v %+v", c, rep.StateLoss)
	}
}

func TestCombineRefusesInvalidInput(t *testing.T) {
	a, b := overlapping()
	da := writeRun(t, a)
	if _, err := Combine([]string{da}); err == nil {
		t.Fatal("one run accepted")
	}
	if _, err := Combine([]string{da, da}); err == nil || !strings.Contains(err.Error(), "given twice") {
		t.Fatalf("same run twice: %v", err)
	}
	b.tol = Tolerances{OpenFDs: 2, Goroutines: 1, ActionFailure: 0.5, ScrapeFailure: 0.5}
	if _, err := Combine([]string{da, writeRun(t, b)}); err == nil || !strings.Contains(err.Error(), "tolerances") {
		t.Fatalf("different tolerances: %v", err)
	}
	if _, err := Combine([]string{da, t.TempDir()}); err == nil {
		t.Fatal("directory without run.json accepted")
	}
	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, RunFile), []byte("{"), 0o600)
	if _, err := Combine([]string{da, bad}); err == nil {
		t.Fatal("invalid run.json accepted")
	}
	os.WriteFile(filepath.Join(bad, RunFile), []byte(`{"run_id":"X"}`), 0o600)
	if _, err := Combine([]string{da, bad}); err == nil {
		t.Fatal("run without samples accepted")
	}
}

func TestCombineMergesInventories(t *testing.T) {
	a, b := overlapping()
	da, db := writeRun(t, a), writeRun(t, b)
	f := newNodeFixture(t)
	snap := func() Inventory {
		return f.collect("lab02")
	}
	early := snap()
	f.addVM(1)
	late := snap()
	withVM1 := snap()
	for _, p := range []string{"sys/class/net/tap1", "run/netns/vm1", "proc/101", "sys/fs/cgroup/agents-cloud", "sys/block/loop1", "sys/block/dm-1"} {
		f.remove(p)
	}
	f.file("proc/self/mountinfo", "22 1 0:21 / /proc rw,nosuid - proc proc rw\n25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n")
	clean := snap()
	f.addVM(2)
	leaked := snap()
	early.Taken, late.Taken = at(-2), at(-1)
	withVM1.Taken, clean.Taken, leaked.Taken = at(17), at(18), at(19)
	// The earliest baseline (A's) is judged: VM 1 appeared after it.
	writeInv(t, da, "lab02"+InventoryBaseline, early)
	writeInv(t, db, "lab02"+InventoryBaseline, late)
	writeInv(t, db, "lab02"+InventoryFinal, withVM1)
	rep, err := Combine([]string{da, db})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Kernel) != 1 || rep.Kernel[0].Status != InventoryLeaked || strings.Join(rep.Kernel[0].Leaked[KindTap], ",") != "tap1" || rep.Pass {
		t.Fatalf("earliest baseline: %+v", rep.Kernel)
	}
	writeInv(t, db, "lab02"+InventoryFinal, clean)
	rep, _ = Combine([]string{da, db})
	if rep.Kernel[0].Status != InventoryPass || !rep.Pass {
		t.Fatalf("clean final: %+v\n%s", rep.Kernel, Markdown(rep))
	}
	// The latest final (A's, after B's clean one) is judged.
	writeInv(t, da, "lab02"+InventoryFinal, leaked)
	rep, _ = Combine([]string{da, db})
	if rep.Kernel[0].Status != InventoryLeaked || strings.Join(rep.Kernel[0].Leaked[KindTap], ",") != "tap2" || rep.Pass {
		t.Fatalf("latest final: %+v", rep.Kernel)
	}
	// An invalid file in either run makes the node incomplete.
	os.WriteFile(filepath.Join(db, InventoryDir, "lab02"+InventoryFinal), []byte("{"), 0o600)
	rep, _ = Combine([]string{da, db})
	if rep.Kernel[0].Status != InventoryIncomplete {
		t.Fatalf("invalid file: %+v", rep.Kernel)
	}
}

func TestCombineJudgesStreams(t *testing.T) {
	a, b := overlapping()
	da, db := writeRun(t, a), writeRun(t, b)
	rep, err := Combine([]string{da, db})
	if err != nil || len(rep.Streams) != 0 || check(rep, "stream_integrity") != nil {
		t.Fatalf("no streams: %+v %v", rep.Streams, err)
	}
	// Run B asked for streams; its one session saw a framebuffer mismatch.
	b.streams = []StreamRecord{{Time: at(6), Phase: PhaseSteady, Worker: 1, Machine: "m00001", Result: streamdriver.Result{Kind: streamdriver.Desktop, Streams: 1, Steps: 1, Latency: testStepLatency(1), IntegrityFailures: 1, Error: "integrity"}}}
	db = writeRun(t, b)
	rep, err = Combine([]string{da, db})
	if c := check(rep, "stream_integrity"); err != nil || rep.Pass || c == nil || c.Status != "fail" || c.Final != 1 || len(rep.Streams) != 1 || check(rep, "stream_sessions") == nil || check(rep, "stream_sessions").Status != "fail" {
		t.Fatalf("combined streams: %+v %v\n%s", c, err, Markdown(rep))
	}
}

func TestIncompleteRunFailsSingleAndCombinedReport(t *testing.T) {
	for name, change := range map[string]func(*RunInfo){
		"missing finish":     func(i *RunInfo) { i.Finished = time.Time{} },
		"missing drain":      func(i *RunInfo) { i.DrainStart = time.Time{} },
		"short steady phase": func(i *RunInfo) { i.Duration = Duration{72 * time.Hour} },
		"no duration":        func(i *RunInfo) { i.Duration = Duration{} },
		"no targets":         func(i *RunInfo) { i.Targets = nil },
		"interrupted":        func(i *RunInfo) { i.Interrupted = true },
		"outside window": func(i *RunInfo) {
			i.SteadyStart = at(3)
			i.Duration = Duration{time.Minute}
		},
		"missing target": func(i *RunInfo) { i.Targets = append(i.Targets, "absent-node") },
	} {
		t.Run(name, func(t *testing.T) {
			a, b := overlapping()
			a.finalReserved = a.baselineReserved
			da, db := writeRun(t, a), writeRun(t, b)
			path := filepath.Join(da, RunFile)
			var info RunInfo
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal(raw, &info); err != nil {
				t.Fatal(err)
			}
			change(&info)
			raw, err = json.Marshal(info)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			single, err := BuildReport(da)
			if err != nil {
				t.Fatal(err)
			}
			combined, err := Combine([]string{da, db})
			if err != nil {
				t.Fatal(err)
			}
			for _, rep := range []Report{single, combined} {
				if c := check(rep, "recorded_run"); rep.Pass || c == nil || c.Status != "fail" || c.Target != "A" {
					t.Errorf("%s accepted incomplete run: %+v", rep.RunID, c)
				}
			}
		})
	}
}

func TestCombineRequiresConcurrentSteadyPhases(t *testing.T) {
	a, b := overlapping()
	c := fakeRun{id: "C", started: 8, baseline: []int{8}, steady: 10, drain: 18, final: []int{20}, finalReserved: 1, finished: 20}
	da, db := writeRun(t, a), writeRun(t, b)
	for _, start := range []int{9, 10, 11, 17} {
		c.steady = start
		rep, err := Combine([]string{writeRun(t, c), db, da})
		if err != nil {
			t.Fatal(err)
		}
		w := check(rep, "combined_window")
		if start == 9 {
			if !rep.Pass || w.Status != "pass" || !strings.Contains(w.Detail, "shared steady time 1m0s") {
				t.Errorf("shared minute: %+v", w)
			}
			continue
		}
		if rep.Pass || w.Status != "fail" || !strings.Contains(w.Detail, "no shared steady time") {
			t.Errorf("start %d: %+v", start, w)
		}
	}
}

func TestCombineChecksEachRequestedWorkload(t *testing.T) {
	a, b := overlapping()
	b.events = []Event{{Time: at(6), Phase: PhaseSteady, Action: ActionCanaryVerify, Outcome: "success", Step: "stop_start", Machine: "m00001"}}
	a.canary, b.canary = true, true
	a.streams = []StreamRecord{}
	b.streams = []StreamRecord{{Time: at(6), Phase: PhaseSteady, Worker: 1, Machine: "m00001", Result: streamdriver.Result{Kind: streamdriver.Desktop, Streams: 1, Steps: 1, Latency: testStepLatency(1)}}}
	da, db := writeRun(t, a), writeRun(t, b)
	rep, err := Combine([]string{db, da})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Pass || check(rep, "stream_sessions").Status != "pass" || check(rep, "state_loss").Status != "pass" {
		t.Errorf("pooled evidence hid missing workload: pass=%v", rep.Pass)
	}
	for _, name := range []string{"run_canary_verifications", "run_stream_sessions"} {
		var statuses = map[string]string{}
		for _, c := range rep.Checks {
			if c.Name == name {
				statuses[c.Target] = c.Status
			}
		}
		if statuses["A"] != "fail" || statuses["B"] != "pass" {
			t.Errorf("%s: %v", name, statuses)
		}
	}
}

func TestCombineRefusesRunWithoutOwnSteadyActions(t *testing.T) {
	for name, events := range map[string][]Event{
		"empty":                {},
		"drain only":           {{Time: at(11), Phase: PhaseDrain, Action: "drain_delete", Outcome: "success"}},
		"drain labeled steady": {{Time: at(5), Phase: PhaseSteady, Action: "drain_delete", Outcome: "success"}},
		"wrong phase":          {{Time: at(5), Phase: PhaseBaseline, Action: "create", Machine: "m00001", Outcome: "success"}},
		"late":                 {{Time: at(11), Phase: PhaseSteady, Action: "create", Machine: "m00001", Outcome: "success"}},
		"missing outcome":      {{Time: at(5), Phase: PhaseSteady, Action: "create"}},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := overlapping()
			a.events = events
			rep, err := Combine([]string{writeRun(t, a), writeRun(t, b)})
			if err != nil {
				t.Fatal(err)
			}
			if c := check(rep, "recorded_run"); rep.Pass || c.Status != "fail" || c.Target != "A" || check(rep, "action_failure_ratio").Status != "pass" {
				t.Fatalf("tenant with no steady actions: %+v", rep.Checks)
			}
		})
	}
}

func TestStreamAttemptsCannotSupplyTenantEvidence(t *testing.T) {
	good := streamdriver.Result{Kind: streamdriver.Desktop, Streams: 1, Steps: 1, Latency: testStepLatency(1)}
	for name, trial := range map[string]streamdriver.Result{
		"login":       {Kind: streamdriver.Desktop, Error: "login_failed"},
		"no open":     {Kind: streamdriver.Desktop, Steps: 1, Latency: testStepLatency(1)},
		"no step":     {Kind: streamdriver.Desktop, Streams: 1},
		"ended early": {Kind: streamdriver.Desktop, Streams: 1, Steps: 1, Latency: testStepLatency(1), Error: "session_ended_early"},
		"unknown":     {Kind: "unknown", Streams: 1, Steps: 1, Latency: testStepLatency(1)},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := overlapping()
			a.finalReserved = a.baselineReserved
			a.events = []Event{{Time: at(6), Phase: PhaseSteady, Action: "create", Machine: "m00001", Outcome: "success"}}
			a.streams = []StreamRecord{{Time: at(6), Phase: PhaseSteady, Worker: 1, Machine: "m00001", Result: trial}}
			b.streams = []StreamRecord{{Time: at(6), Phase: PhaseSteady, Worker: 1, Machine: "m00001", Result: good}}
			da, db := writeRun(t, a), writeRun(t, b)
			single, err := BuildReport(da)
			if err != nil {
				t.Fatal(err)
			}
			if single.Pass || check(single, "stream_sessions").Status != "fail" || check(single, "action_failure_ratio").Status != "pass" || len(single.Streams) != 1 || single.Streams[0].Sessions != 1 {
				t.Fatalf("single: %+v", single.Checks)
			}
			pooled, err := Combine([]string{da, db})
			if err != nil {
				t.Fatal(err)
			}
			if c := check(pooled, "run_stream_sessions"); pooled.Pass || c.Target != "A" || c.Status != "fail" || check(pooled, "stream_sessions").Final != 1 || check(pooled, "action_failure_ratio").Status != "pass" || check(pooled, "stream_integrity").Status != "pass" {
				t.Fatalf("combined: %+v", pooled.Checks)
			}
		})
	}
}

func TestCombineCountsVerifiedSessionsInTheirOwnWindow(t *testing.T) {
	a, b := overlapping()
	session := StreamRecord{Time: at(11), Phase: PhaseSteady, Worker: 1, Machine: "m00001", Result: streamdriver.Result{Kind: streamdriver.Terminal, Streams: 1, Steps: 1, Latency: testStepLatency(1)}}
	// Both tenants report the same completion time. Only B is still steady.
	a.streams = []StreamRecord{session}
	b.streams = []StreamRecord{session}
	db := writeRun(t, b)
	rep, err := Combine([]string{db, writeRun(t, a)})
	if err != nil || rep.Pass || check(rep, "stream_sessions").Final != 1 || check(rep, "run_stream_sessions").Status != "fail" {
		t.Fatalf("outside A: %v %+v", err, rep.Checks)
	}
	session.Time = at(6)
	a.streams = []StreamRecord{session}
	rep, err = Combine([]string{db, writeRun(t, a)})
	if err != nil || !rep.Pass || check(rep, "stream_sessions").Final != 2 || rep.Streams[0].Sessions != 2 {
		t.Fatalf("both verified: %v %+v", err, rep.Checks)
	}
}
