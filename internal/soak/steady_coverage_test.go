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
	empty := ok("node", 40)
	empty.Values = nil
	samples := []Sample{ok("cp", 50), ok("node", 11), empty, ok("node", 62)}
	got, why := info.steadyCoverage(samples)
	if why != "" || got[0].Longest != 49*time.Minute || got[0].From != at(1) ||
		got[1].Longest != 50*time.Minute || got[1].To != at(61) || got[1].Samples != 1 {
		t.Fatalf("unexpected coverage %+v: %s", got, why)
	}
	if _, why := info.steadyCoverage(append(samples, ok("cp", 49))); why == "" {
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
