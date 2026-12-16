package soak

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func withProcessGauges(m map[string]float64) map[string]float64 {
	m["shapebox_process_open_fds"] = 10
	m["shapebox_go_goroutines"] = 20
	m["shapebox_process_resident_memory_bytes"] = 1048576
	m["shapebox_go_gc_pause_p99_seconds"] = 0
	return m
}

func TestProcessEvidence(t *testing.T) {
	const fds = "shapebox_process_open_fds"
	const rss = "shapebox_process_resident_memory_bytes"
	const gc = "shapebox_go_gc_pause_p99_seconds"
	const goroutines = "shapebox_go_goroutines"
	for _, tc := range []struct {
		name string
		edit func([]Sample)
		pass bool
	}{
		{"complete", func(s []Sample) { s[1].Values[gc] = 0.001 }, true},
		{"no process measurements", func(s []Sample) {
			for i := range s {
				s[i].Values = map[string]float64{"shapebox_capacity_reserved_machines": 0}
			}
		}, false},
		{"no GC", func(s []Sample) {
			for i := range s {
				delete(s[i].Values, gc)
			}
		}, false},
		{"missing baseline", func(s []Sample) { delete(s[0].Values, rss) }, false},
		{"missing steady", func(s []Sample) { delete(s[1].Values, goroutines) }, false},
		{"missing final", func(s []Sample) { delete(s[2].Values, fds) }, false},
		{"zero RSS", func(s []Sample) { s[2].Values[rss] = 0 }, false},
		{"negative GC", func(s []Sample) { s[2].Values[gc] = -1 }, false},
		{"nonfinite GC", func(s []Sample) { s[1].Values[gc] = math.NaN() }, false},
		{"labelled", func(s []Sample) { s[1].Values[fds+`{extra="x"}`] = 0 }, false},
		{"last exact legacy FD count", func(s []Sample) { s[1].Values[fds] = 65535 }, true},
		{"legacy saturated FD count", func(s []Sample) { s[1].Values[fds] = 65536 }, false},
		{"above FD bound", func(s []Sample) { s[1].Values[fds] = 65537 }, false},
		{"fractional", func(s []Sample) { s[1].Values[goroutines] = 0.5 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var samples []Sample
			for i, p := range []string{PhaseBaseline, PhaseSteady, PhaseFinal} {
				samples = append(samples, Sample{Time: at(i), Phase: p, Target: "cp", OK: true, Values: withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 0})})
			}
			tc.edit(samples)
			rep := Evaluate(RunInfo{}, samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
			if rep.Pass != tc.pass {
				t.Fatalf("pass=%t checks=%+v", rep.Pass, rep.Checks)
			}
			if c := check(rep, "process_evidence"); c == nil || c.Status != statusOf(tc.pass) {
				t.Fatalf("unexpected check %+v", c)
			}
			if !tc.pass && check(rep, "open_fds") != nil {
				t.Fatal("reported process comparison on invalid evidence")
			}
		})
	}
}

func TestProcessEvidenceScrape(t *testing.T) {
	for _, extra := range []string{"shapebox_process_open_fds 100", "shapebox_process_open_fds NaN", "shapebox_go_gc_pause_p99_seconds +Inf"} {
		t.Run(extra, func(t *testing.T) {
			metric, _, _ := strings.Cut(extra, " ")
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintln(w, extra)
				for k, v := range withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 0}) {
					fmt.Fprintln(w, k, v)
				}
				if strings.HasSuffix(extra, "100") {
					fmt.Fprintln(w, metric, 0)
				}
			}))
			defer srv.Close()
			s := NewScraper(nil).Scrape(t.Context(), Target{Name: "cp", URL: srv.URL}, PhaseSteady)
			if _, ok := s.Values["shapebox_capacity_reserved_machines"]; !s.OK || !ok {
				t.Fatalf("lost unrelated evidence: %+v", s)
			}
			if _, ok := s.Values[metric]; ok {
				t.Fatal("retained duplicate")
			}
		})
	}
}

func TestCombinedProcessEvidence(t *testing.T) {
	a, b := overlapping()
	first, second := writeRun(t, a), writeRun(t, b)
	editSamples(t, first, func(samples []Sample) []Sample {
		delete(samples[len(samples)-1].Values, "shapebox_go_gc_pause_p99_seconds")
		return samples
	})
	for _, dirs := range [][]string{{first, second}, {second, first}} {
		rep, err := Combine(dirs)
		if err != nil {
			t.Fatal(err)
		}
		if c := check(rep, "process_evidence"); rep.Pass || c == nil || c.Status != "fail" {
			t.Fatalf("peer concealed missing GC observation: %+v", rep.Checks)
		}
	}
}

func TestCombinedProcessEndpointTies(t *testing.T) {
	record := func(id string) string {
		return writeRun(t, fakeRun{id: id, baseline: []int{1}, steady: 2, drain: 10, final: []int{11}, finished: 12})
	}
	a, b := record("A"), record("B")
	editSamples(t, a, func(s []Sample) []Sample {
		s[len(s)-1].Values["shapebox_process_open_fds"]++
		return s
	})
	for _, dirs := range [][]string{{a, b}, {b, a}} {
		rep, err := Combine(dirs)
		if err != nil {
			t.Fatal(err)
		}
		if c := check(rep, "process_evidence"); rep.Pass || c == nil || c.Status != "fail" || !strings.Contains(c.Detail, "conflicting") {
			t.Fatalf("order-dependent leak check: %+v", rep.Checks)
		}
	}
}

func TestValidProcessReadingsStillEnforceLimits(t *testing.T) {
	var samples []Sample
	for i, p := range []string{PhaseBaseline, PhaseSteady, PhaseFinal} {
		samples = append(samples, Sample{Time: at(i), Phase: p, Target: "cp", OK: true, Values: withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 0})})
	}
	final := samples[2].Values
	final["shapebox_go_gc_pause_p99_seconds"] = 0.025
	final["shapebox_process_resident_memory_bytes"] *= 2
	final["shapebox_process_open_fds"]++
	final["shapebox_go_goroutines"]++
	rep := Evaluate(RunInfo{}, samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
	if c := check(rep, "process_evidence"); c == nil || c.Status != "pass" || rep.Pass {
		t.Fatalf("unexpected evidence verdict %+v", rep.Checks)
	}
	for _, name := range []string{"gc_pause_p99", "resident_growth_ratio", "open_fds", "goroutines"} {
		if c := check(rep, name); c == nil || c.Status != "fail" {
			t.Fatalf("missing breach %s: %+v", name, c)
		}
	}
}
