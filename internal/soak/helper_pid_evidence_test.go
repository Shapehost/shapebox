package soak

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHelperPIDEvidence(t *testing.T) {
	const node = `shapebox_build_info{component="node-agent",version="fixture"}`
	for _, tc := range []struct {
		name string
		edit func([]Sample)
		pass bool
	}{
		{"complete", func([]Sample) {}, true},
		{"missing baseline", func(s []Sample) { delete(s[0].Values, helperPIDs) }, false},
		{"missing steady", func(s []Sample) { delete(s[1].Values, helperPIDs) }, false},
		{"missing final", func(s []Sample) { delete(s[2].Values, helperPIDs) }, false},
		{"build only", func(s []Sample) {
			for i := range s {
				delete(s[i].Values, helperPIDs)
				s[i].Values[node] = 1
			}
		}, false},
		{"cgroup only", func(s []Sample) {
			for i := range s {
				delete(s[i].Values, helperPIDs)
				s[i].Values["shapebox_node_helper_cgroup_memory_bytes"] = 1024
			}
		}, false},
		{"extra label", func(s []Sample) { s[1].Values[helperPIDs+`{extra="x"}`] = 1 }, false},
		{"fractional", func(s []Sample) { s[1].Values[helperPIDs] = 0.5 }, false},
		{"nonfinite", func(s []Sample) { s[1].Values[helperPIDs] = math.Inf(1) }, false},
		{"negative", func(s []Sample) { s[1].Values[helperPIDs] = -1 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var samples []Sample
			for i, p := range []string{PhaseBaseline, PhaseSteady, PhaseFinal} {
				samples = append(samples, Sample{Time: at(i), Phase: p, Target: "host", OK: true, Values: withProcessGauges(map[string]float64{helperPIDs: []float64{5, 8, 5}[i]})})
			}
			tc.edit(samples)
			for i, p := range []string{PhaseBaseline, PhaseSteady, PhaseFinal} {
				samples = append(samples, Sample{Time: at(i), Phase: p, Target: "cp", OK: true, Values: withProcessGauges(map[string]float64{"shapebox_capacity_reserved_machines": 0, "shapebox_node_ca_remaining_seconds": 60})})
			}
			rep := Evaluate(RunInfo{}, samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
			if c := check(rep, "helper_pid_evidence"); c == nil || c.Target != "host" || c.Status != statusOf(tc.pass) || rep.Pass != tc.pass || (check(rep, "helper_processes") != nil) != tc.pass {
				t.Fatal(rep.Checks)
			}
		})
	}
}

func TestHelperPIDCollector(t *testing.T) {
	for _, extra := range []string{"1", "NaN", "+Inf"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintln(w, helperPIDs, extra)
			fmt.Fprintln(w, helperPIDs, 5)
			fmt.Fprintln(w, processFDs, 10)
		}))
		sample := NewScraper(nil).Scrape(t.Context(), Target{Name: "host", URL: srv.URL}, PhaseSteady)
		srv.Close()
		if _, present := sample.Values[helperPIDs]; present || !sample.InvalidHelperPIDs || !sample.OK || sample.Values[processFDs] != 10 {
			t.Fatal(sample)
		}
		if c := helperPIDCheck("host", &targetSamples{all: []Sample{sample}}); c == nil || c.Status != "fail" {
			t.Fatal(c)
		}
	}
}

func TestCombinedHelperPIDEvidence(t *testing.T) {
	a, b := overlapping()
	a.sampleValues = func(m map[string]float64) { m[helperPIDs] = 5 }
	b.sampleValues = a.sampleValues
	first, second := writeRun(t, a), writeRun(t, b)
	editSamples(t, first, func(rows []Sample) []Sample {
		delete(rows[len(rows)-1].Values, helperPIDs)
		return rows
	})
	for _, dirs := range [][]string{{first, second}, {second, first}} {
		rep, err := Combine(dirs)
		if err != nil {
			t.Fatal(err)
		}
		if c := check(rep, "helper_pid_evidence"); c == nil || c.Status != "fail" || rep.Pass {
			t.Fatal(rep.Checks)
		}
	}
}
