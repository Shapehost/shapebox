package soak

import (
	"bytes"
	"testing"

	"github.com/shapehost/shapebox/internal/metrics"
)

// A fresh registry models a process restart. Drive the real per-family cap
// and Prometheus exposition rather than manufacturing the refusal count.
func TestSoakRegistryRefusalAcrossRestart(t *testing.T) {
	var samples []Sample
	scrape := func(r *metrics.Registry, phase string) {
		t.Helper()
		var b bytes.Buffer
		if _, err := r.WriteTo(&b); err != nil {
			t.Fatal(err)
		}
		exp, err := metrics.ParseText(&b)
		if err != nil {
			t.Fatal(err)
		}
		s := Sample{Target: "cp", Time: at(len(samples)), Phase: phase, OK: true, Values: map[string]float64{}}
		for _, point := range exp.Samples {
			s.Values[point.Key()] = point.Value
		}
		samples = append(samples, s)
	}
	start := func() (*metrics.Registry, *metrics.CounterVec) {
		r := metrics.NewRegistry(64)
		r.MustGauge(metrics.Opts{Name: "shapebox_capacity_reserved_machines", Help: "Machines"}).With().Set(0)
		c := r.MustCounter(metrics.Opts{Name: "test_requests_total", Help: "Requests", Labels: []string{"route"}, MaxSeries: 1})
		c.With("create").Inc()
		return r, c
	}
	r, c := start()
	scrape(r, PhaseBaseline)
	c.With("create").Inc()
	scrape(r, PhaseSteady)
	c.With("resume").Inc()
	if r.Refused() != 1 {
		t.Fatal("expected one refused series")
	}
	scrape(r, PhaseSteady)
	restarted, _ := start()
	scrape(restarted, PhaseFinal)
	events := []Event{{Time: at(1), Phase: PhaseSteady, Action: "create", Outcome: "success"}}
	report := Evaluate(RunInfo{}, samples, events)
	if got := check(report, "series_refused"); got == nil || got.Status != "fail" || got.Baseline != 0 || got.Final != 0 || got.Detail == "" || report.Pass {
		t.Fatalf("refusal disappeared across restart: %+v", got)
	}
	// Without the incident the same restart and ordinary traffic are clean.
	clean := []Sample{samples[0], samples[1], samples[3]}
	if r := Evaluate(RunInfo{}, clean, events); !r.Pass {
		t.Fatalf("clean run: %+v", r.Checks)
	}
}

func TestSoakOOMCounterEvidence(t *testing.T) {
	for name, metric := range map[string]string{
		"helper_oom_kills": "shapebox_node_helper_cgroup_oom_kills_total",
		"host_oom_kills":   "shapebox_node_host_oom_kills_total",
	} {
		for _, tc := range []struct {
			name   string
			values []float64
			pass   bool
		}{
			{"unchanged", []float64{4, 4, 4}, true},
			{"reset alone", []float64{4, 0, 0}, true},
			{"increase before reset", []float64{4, 5, 0}, false},
			{"increase after reset", []float64{4, 0, 1}, false},
			{"invalid throughout", []float64{0.5, 0.5, 0.5}, false},
			{"unexpected labels", []float64{4, 4, 4}, false},
			{"missing at load", []float64{4, -1, 4}, false},
			{"missing at drain", []float64{4, 4, -1}, false},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				var samples []Sample
				for i, phase := range []string{PhaseBaseline, PhaseSteady, PhaseFinal} {
					values := map[string]float64{}
					if tc.values[i] >= 0 {
						values[metric] = tc.values[i]
					}
					if tc.name == "unexpected labels" {
						values[metric+`{extra="label"}`] = 0
					}
					samples = append(samples, Sample{Target: "node", Time: at(i), Phase: phase, OK: true, Values: values},
						Sample{Target: "cp", Time: at(i), Phase: phase, OK: true, Values: map[string]float64{"shapebox_capacity_reserved_machines": 0}})
				}
				rep := Evaluate(RunInfo{}, samples, []Event{{Phase: PhaseSteady, Action: "create", Outcome: "success"}})
				if c := check(rep, name); c == nil || c.Target != "node" || c.Status != statusOf(tc.pass) || rep.Pass != tc.pass {
					t.Fatalf("pass=%t check=%+v", rep.Pass, c)
				}
			})
		}
	}
}

func TestCombinedSoakCounterEvidence(t *testing.T) {
	a, b := overlapping()
	// The first tenant records a refusal at load and the registry resets
	// before the second tenant's baseline. Neither joint endpoint shows it.
	for _, run := range []*fakeRun{&a, &b} {
		run.sampleValues = func(m map[string]float64) {
			m["shapebox_metrics_series_refused_total"] = 0
			if run == &a && m["shapebox_capacity_reserved_machines"] == 5 {
				m["shapebox_metrics_series_refused_total"] = 1
			}
		}
	}
	rep, err := Combine([]string{writeRun(t, a), writeRun(t, b)})
	if err != nil {
		t.Fatal(err)
	}
	if c := check(rep, "series_refused"); c == nil || c.Status != "fail" || rep.Pass {
		t.Fatalf("pass=%t check=%+v", rep.Pass, c)
	}
}
