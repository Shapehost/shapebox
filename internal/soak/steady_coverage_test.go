package soak

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func editSamples(t *testing.T, dir string, edit func([]Sample) []Sample) {
	t.Helper()
	samples, err := ReadSamples(dir)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, SamplesFile))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, s := range edit(samples) {
		if err := json.NewEncoder(f).Encode(s); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRecordedSampleConsistency(t *testing.T) {
	a, b := soakPair()
	peer := writeRun(t, b)
	for name, edit := range map[string]func(*Sample){
		"unknown target":      func(s *Sample) { s.Target = "other" },
		"success with error":  func(s *Sample) { s.Error = "parse" },
		"unknown phase":       func(s *Sample) { s.Phase = "warming" },
		"steady before start": func(s *Sample) { s.Time = at(a.steady).Add(-time.Nanosecond) },
		"scrape after finish": func(s *Sample) { s.Time = at(a.finished).Add(time.Nanosecond) },
		"late baseline":       func(s *Sample) { s.Phase = PhaseBaseline },
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRun(t, a)
			editSamples(t, dir, func(samples []Sample) []Sample {
				extra := samples[2]
				extra.Time = at(a.steady + 10)
				edit(&extra)
				return append(samples[:3:3], extra, samples[3])
			})
			one, err := BuildReport(dir)
			if err != nil {
				t.Fatal(err)
			}
			both, err := Combine([]string{dir, peer})
			if err != nil {
				t.Fatal(err)
			}
			for _, rep := range []Report{one, both} {
				if c := check(rep, "recorded_run"); c == nil || c.Target != "A" || c.Status != "fail" || rep.Pass {
					t.Errorf("%s credited inconsistent scrape", rep.RunID)
				}
			}
		})
	}
}

func TestCleanupScrapeBoundaries(t *testing.T) {
	a, b := soakPair()
	b.baselineReserved = b.finalReserved
	// B drains later. A sample just before B's drain is already outside
	// the shared window but still has to agree with B's own boundary.
	peer := writeRun(t, a)
	for _, phase := range []string{PhaseDrain, PhaseFinal} {
		for _, offset := range []time.Duration{-time.Nanosecond, 0} {
			t.Run(phase+"/"+offset.String(), func(t *testing.T) {
				dir := writeRun(t, b)
				editSamples(t, dir, func(samples []Sample) []Sample {
					extra := samples[3]
					extra.Phase, extra.Time = phase, at(b.drain).Add(offset)
					return append(samples[:3:3], extra, samples[3])
				})
				one, err := BuildReport(dir)
				if err != nil {
					t.Fatal(err)
				}
				both, err := Combine([]string{dir, peer})
				if err != nil {
					t.Fatal(err)
				}
				want := offset == 0
				for _, rep := range []Report{one, both} {
					if rep.Pass != want || (rep.Observation != nil) != want {
						t.Errorf("%s: pass=%v observation=%v, want both %v", rep.RunID, rep.Pass, rep.Observation != nil, want)
					}
				}
			})
		}
	}
}

func TestSteadyScrapeGapsByTenant(t *testing.T) {
	a, b := soakPair()
	dir := writeRun(t, a)
	start := at(a.steady)
	first := start.Add(time.Hour)
	last := start.Add(71*time.Hour + time.Nanosecond)
	editSamples(t, dir, func(samples []Sample) []Sample {
		early, late := samples[2], samples[2]
		early.Time, late.Time = first, last
		failed := Sample{Time: start.Add(15 * time.Hour), Target: "cp", Phase: PhaseSteady, Error: "unreachable"}
		return []Sample{samples[0], samples[1], early, failed, late, samples[3]}
	})
	one, err := BuildReport(dir)
	if err != nil {
		t.Fatal(err)
	}
	both, err := Combine([]string{dir, writeRun(t, b)})
	if err != nil {
		t.Fatal(err)
	}
	want := SteadyCoverage{RunID: a.id, Target: "cp", Samples: 2, From: first, To: last, Longest: 70*time.Hour + time.Nanosecond}
	for _, rep := range []Report{one, both} {
		if !rep.Pass || len(rep.SteadyCoverage) == 0 || rep.SteadyCoverage[0] != want {
			t.Fatalf("wrong coverage for %s: %+v", rep.RunID, rep.SteadyCoverage)
		}
		if !strings.Contains(Markdown(rep), "| A | cp | 2 | 70h0m0.000000001s |") {
			t.Fatal("markdown lost the measured interval")
		}
	}
	if len(both.SteadyCoverage) != 2 || both.SteadyCoverage[1].RunID != b.id || both.SteadyCoverage[1].Longest != 72*time.Hour {
		t.Fatal("pooled samples hid peer gap")
	}
}

func TestSteadyScrapeBoundaryGaps(t *testing.T) {
	info := RunInfo{Started: at(0), SteadyStart: at(1), DrainStart: at(61), Finished: at(63), Targets: []string{"cp", "node"}}
	ok := func(target string, m int) Sample {
		return Sample{Time: at(m), Target: target, Phase: PhaseSteady, OK: true, Values: map[string]float64{"count": 1}}
	}
	// Different targets may finish in either order. The empty and
	// late samples cannot shorten the interval without data.
	empty := ok("node", 51)
	empty.Values = nil
	other := ok("cp", 52)
	other.Values = nil
	samples := []Sample{ok("cp", 50), ok("node", 11), empty, other, ok("node", 62)}
	got, why := info.steadyCoverage(samples)
	if why != "" || got[0].Longest != 49*time.Minute || got[0].From != at(1) ||
		got[1].Longest != 50*time.Minute || got[1].To != at(61) || got[1].Samples != 1 {
		t.Fatalf("unexpected coverage %+v: %s", got, why)
	}
	if _, why := info.steadyCoverage(append(samples[:2:2], ok("cp", 49))); why == "" {
		t.Fatal("accepted reversed same-target sample order")
	}
	got, why = info.steadyCoverage(samples[:1])
	if why == "" || got[1].Samples != 0 || got[1].Longest != time.Hour {
		t.Fatal("missing target should fail with the whole interval uncovered")
	}
	info.Targets = []string{"cp", "cp"}
	if _, why := info.steadyCoverage(samples[:1]); why == "" {
		t.Fatal("duplicate target accepted")
	}
}

func TestObservationWindowForRecordedReports(t *testing.T) {
	a, b := soakPair()
	regular := func(r fakeRun) string {
		dir := writeRun(t, r)
		editSamples(t, dir, func(samples []Sample) []Sample {
			out := samples[:3:3]
			for i := 1; i < 72; i++ {
				s := samples[2]
				s.Time = s.Time.Add(time.Duration(i) * time.Hour)
				out = append(out, s)
			}
			return append(out, samples[3])
		})
		return dir
	}
	dir := regular(a)
	one, err := BuildReport(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !one.Pass || check(one, "observation_72h") != nil {
		t.Fatal("default report applied the optional check")
	}
	one.Require72HourCoverage(time.Hour)
	if !one.Pass || one.Observation.Shared != 72*time.Hour || one.Observation.Longest != time.Hour ||
		!strings.Contains(Markdown(one), "72-hour coverage requested") {
		t.Fatal("exact duration or gap boundary failed")
	}
	// Both runs last 72 hours but their shared window is three minutes short.
	both, err := Combine([]string{dir, regular(b)})
	if err != nil {
		t.Fatal(err)
	}
	if !both.Pass || both.Observation.Shared != 72*time.Hour-3*time.Minute ||
		both.Observation.Start != at(b.steady) || both.Observation.End != at(a.drain) ||
		both.Observation.Targets[0].Samples != 71 {
		t.Fatal("incorrect shared interval")
	}
	both.Require72HourCoverage(time.Hour)
	if both.Pass || check(both, "observation_72h").Status != "fail" {
		t.Fatal("credited staggered starts")
	}
	// Concurrent runs may share target labels but cannot borrow observations.
	b.steady, b.drain = a.steady, a.drain
	b.started, b.baseline, b.baselineReserved = a.started, a.baseline, a.baselineReserved
	for _, sparse := range []bool{false, true} {
		peer := regular(b)
		if sparse {
			peer = writeRun(t, b)
		}
		both, err = Combine([]string{peer, dir})
		if err != nil {
			t.Fatal(err)
		}
		if !both.Pass {
			t.Fatalf("ordinary combined verdict changed: %+v", both.Checks)
		}
		both.Require72HourCoverage(time.Hour)
		if both.Pass == sparse || sparse && both.Observation.Longest != 72*time.Hour {
			t.Fatal("tenant scrape gap lost")
		}
	}
}

func TestFailedScrapeReplay(t *testing.T) {
	a, b := soakPair()
	b.steady, b.drain = a.steady, a.drain
	b.started, b.baseline, b.baselineReserved = a.started, a.baseline, a.baselineReserved
	// Two good samples cover 72 hours with a 36-hour gap limit.
	// One failed request falls within the configured failure tolerance.
	record := func(run fakeRun, failed Sample) string {
		dir := writeRun(t, run)
		editSamples(t, dir, func(samples []Sample) []Sample {
			first := samples[2]
			next := first
			next.Time = first.Time.Add(36 * time.Hour)
			failed.Time, failed.Phase, failed.Target = first.Time.Add(time.Hour), PhaseSteady, first.Target
			return []Sample{samples[0], samples[1], first, failed, next, samples[3]}
		})
		return dir
	}
	peer := record(b, Sample{Error: "unreachable"})
	for _, tc := range []struct {
		name   string
		sample Sample
		valid  bool
	}{
		{"ordinary failure", Sample{Error: "unreachable"}, true},
		{"missing error", Sample{}, false},
		{"partial readings", Sample{Error: "parse", Values: map[string]float64{"count": 1}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := record(a, tc.sample)
			one, err := BuildReport(dir)
			if err != nil {
				t.Fatal(err)
			}
			both, err := Combine([]string{dir, peer})
			if err != nil {
				t.Fatal(err)
			}
			for _, rep := range []Report{one, both} {
				c := check(rep, "recorded_run")
				if c == nil || c.Target != a.id || c.Status != statusOf(tc.valid) || rep.Pass != tc.valid {
					t.Fatalf("%s recorded_run=%+v pass=%v", rep.RunID, c, rep.Pass)
				}
				rep.Require72HourCoverage(36 * time.Hour)
				if rep.Pass != tc.valid || check(rep, "observation_72h").Status != statusOf(tc.valid) {
					t.Errorf("%s credited inconsistent coverage: %+v", rep.RunID, rep.Observation)
				}
			}
		})
	}
}

func TestObservationWindowBoundsAndSparseData(t *testing.T) {
	start := at(1)
	run := recordedRun{info: RunInfo{RunID: "a", Started: at(0), SteadyStart: start, DrainStart: start.Add(73 * time.Hour), Finished: start.Add(74 * time.Hour), Duration: Duration{72 * time.Hour}, Targets: []string{"cp"}}}
	sample := func(d time.Duration) Sample {
		return Sample{Time: start.Add(d), Phase: PhaseSteady, Target: "cp", OK: true, Values: map[string]float64{"count": 1}}
	}
	failed, empty := sample(20*time.Hour), sample(50*time.Hour)
	failed.OK, failed.Error, failed.Values = false, "unreachable", nil
	empty.Values = nil
	run.samples = []Sample{failed, sample(36 * time.Hour), sample(36 * time.Hour), empty, sample(73 * time.Hour)}
	r := Report{Pass: true, Observation: observationWindow([]recordedRun{run})}
	r.Require72HourCoverage(40 * time.Hour)
	if r.Pass || r.Observation.Shared != 72*time.Hour || r.Observation.Targets[0].Samples != 1 || r.Observation.Longest != 36*time.Hour {
		t.Fatal("duplicate, failed, empty or late scrape counted")
	}
	run.samples = []Sample{sample(24 * time.Hour), sample(48*time.Hour + time.Nanosecond)}
	r = Report{Pass: true, Observation: observationWindow([]recordedRun{run})}
	r.Require72HourCoverage(24 * time.Hour)
	if r.Pass || r.Observation.Longest != 24*time.Hour+time.Nanosecond {
		t.Fatal("rounded excessive interior gap")
	}
	run.info.Duration = Duration{72*time.Hour - time.Nanosecond}
	r = Report{Pass: true, Observation: observationWindow([]recordedRun{run})}
	r.Require72HourCoverage(25 * time.Hour)
	if r.Pass {
		t.Fatal("action completion after scheduling stopped extended workload window")
	}
	run.info.Interrupted = true
	if observationWindow([]recordedRun{run}) != nil {
		t.Fatal("credited interrupted recording")
	}
}

// A batch records targets in completion order with their request start times.
// Each case preserves per-target ordering, including the invalid recordings.
func TestRecordedCrossTargetPhaseOrder(t *testing.T) {
	a, b := soakPair()
	record := func(t *testing.T, run fakeRun, scenario string) string {
		t.Helper()
		dir := writeRun(t, run)
		info, err := readRunInfo(dir)
		if err != nil {
			t.Fatal(err)
		}
		info.Targets = append(info.Targets, "node")
		raw, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, RunFile), raw, 0600); err != nil {
			t.Fatal(err)
		}
		editSamples(t, dir, func(samples []Sample) []Sample {
			node := func(s Sample) Sample {
				s.Target = "node"
				s.Values = withProcessGauges(map[string]float64{})
				return s
			}
			base, steady, final := samples[1], samples[2], samples[3]
			late, drain := steady, steady
			late.Time = info.DrainStart
			drain.Phase, drain.Time = PhaseDrain, info.DrainStart
			out := []Sample{
				samples[0], node(samples[0]), base, node(base),
				steady, node(steady), late, node(late),
				drain, node(drain), final, node(final),
			}
			switch scenario {
			case "incomplete final":
				return out[:11]
			case "incomplete steady":
				return append(out[:7:7], out[8:]...)
			case "aligned", "overlapping":
				start := info.SteadyStart
				middle := steady
				middle.Time = start.Add(36 * time.Hour)
				nodeFirst := node(steady)
				nodeFirst.Time = middle.Time
				if scenario == "overlapping" {
					nodeFirst.Time = nodeFirst.Time.Add(time.Nanosecond)
				}
				return append(out[:4:4], steady, nodeFirst, middle, node(middle), late, node(late), final, node(final))
			case "duplicate in batch":
				out[5], out[6] = out[6], out[5]
			case "later batch starts early", "failed request finishes late":
				out[5].Time = late.Time
				out[6].Time = late.Time.Add(-time.Nanosecond)
				if scenario == "failed request finishes late" {
					out[5].OK, out[5].Error, out[5].Values = false, "unreachable", nil
				}
			case "partial final sampler":
				return append(out[:10:10], final, final, node(final))
			case "reversed within phase":
				out[7].Time = late.Time.Add(-time.Nanosecond)
			case "baseline after steady":
				out[3].Time = steady.Time
				out[3], out[4] = out[4], out[3]
			case "steady after drain":
				out[7], out[8] = out[8], out[7]
			case "drain after final":
				out[9].Time = final.Time
				out[9], out[10] = out[10], out[9]
			case "drain predates steady":
				// A batch dispatched in steady may start a scrape after
				// DrainStart, but all subsequent batches must start later.
				out[6].Time = late.Time.Add(time.Nanosecond)
				out[8].Time = out[6].Time
			case "final predates failed drain":
				out[8] = Sample{Time: final.Time.Add(time.Nanosecond), Phase: PhaseDrain, Target: "cp", Error: "unreachable"}
				out[10].Time = out[8].Time
			}
			return out
		})
		return dir
	}
	t.Run("shared coverage", func(t *testing.T) {
		peer := record(t, a, "aligned")
		other := a
		other.id = b.id
		for _, scenario := range []string{"aligned", "overlapping"} {
			dir := record(t, other, scenario)
			one, err := BuildReport(dir)
			if err != nil {
				t.Fatal(err)
			}
			both, err := Combine([]string{peer, dir})
			if err != nil {
				t.Fatal(err)
			}
			for _, rep := range []Report{one, both} {
				rep.Require72HourCoverage(37 * time.Hour)
				want := scenario == "aligned"
				if rep.Pass != want || check(rep, "observation_72h").Status != statusOf(want) || (rep.Observation != nil) != want {
					t.Errorf("%s %s: %+v", scenario, rep.RunID, rep.Checks)
				}
			}
		}
	})
	peer := record(t, b, "simultaneous")
	for _, name := range []string{"simultaneous", "incomplete final", "incomplete steady", "duplicate in batch", "later batch starts early", "failed request finishes late", "partial final sampler", "reversed within phase", "baseline after steady", "steady after drain", "drain after final", "drain predates steady", "final predates failed drain"} {
		t.Run(name, func(t *testing.T) {
			dir := record(t, a, name)
			one, err := BuildReport(dir)
			if err != nil {
				t.Fatal(err)
			}
			both, err := Combine([]string{peer, dir})
			if err != nil {
				t.Fatal(err)
			}
			want := name == "simultaneous" || name == "reversed within phase" || name == "partial final sampler"
			for _, rep := range []Report{one, both} {
				c := check(rep, "recorded_run")
				if c == nil || c.Target != a.id || c.Status != statusOf(want) || rep.Pass != want || (rep.Observation != nil) != want {
					t.Errorf("%s: check=%+v pass=%v observation=%v", rep.RunID, c, rep.Pass, rep.Observation != nil)
				}
			}
		})
	}
}
