package soak

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestClientLatencyRows(t *testing.T) {
	actions := actionStats([]Event{
		{Action: "create", Outcome: "failure", Seconds: 5},
		{Action: "resume", Outcome: "success", Seconds: 0},
		{Action: "suspend", Outcome: "success", Seconds: 0.0001},
	})
	md := Markdown(Report{Actions: actions})
	for _, row := range []string{
		"| create | 1 | 1 | — | — | — | — |",
		"| resume | 1 | 0 | 0.000 | 0.000 | 0.000 | 0.000 |",
		"| suspend | 1 | 0 | <0.001 | <0.001 | <0.001 | <0.001 |",
	} {
		if !strings.Contains(md, row) {
			t.Fatalf("missing row %s", row)
		}
	}
}

func TestRecorderNumberRoundTrip(t *testing.T) {
	dir := t.TempDir()
	rec, err := OpenRecorder(dir)
	if err != nil {
		t.Fatal(err)
	}
	values := []float64{0, math.SmallestNonzeroFloat64, 1e-7, 0.000001, 1.5, 1 << 53, 1e20, 1e21, math.MaxFloat64}
	for _, v := range values {
		if err := rec.Event(Event{Seconds: v}); err != nil {
			t.Fatal(err)
		}
		if err := rec.Sample(Sample{Values: map[string]float64{"gauge": -v}}); err != nil {
			t.Fatal(err)
		}
	}
	manifest, err := rec.closeWithManifest()
	if err != nil {
		t.Fatal(err)
	}
	events, err := ReadEvents(dir, manifest)
	if err != nil || len(events) != len(values) {
		t.Fatalf("read %d events: %v", len(events), err)
	}
	samples, err := ReadSamples(dir, manifest)
	if err != nil || len(samples) != len(values) {
		t.Fatalf("read %d samples: %v", len(samples), err)
	}
	for i, v := range values {
		gauge, ok := samples[i].Values["gauge"]
		if !ok || math.Float64bits(gauge) != math.Float64bits(-v) || math.Float64bits(events[i].Seconds) != math.Float64bits(v) {
			t.Errorf("changed measurement %g", v)
		}
	}
}

func TestServerLatencyOverflowRanks(t *testing.T) {
	// Baseline observations must not change the rank of the next 100 calls.
	sample := func(finite, total float64) *Sample {
		return &Sample{Values: map[string]float64{
			`helper_seconds_bucket{le="30"}`:   finite,
			`helper_seconds_bucket{le="+Inf"}`: total,
			"helper_seconds_count":             total,
			"helper_seconds_sum":               finite*20 + (total-finite)*40,
		}}
	}
	for _, tc := range []struct {
		finite float64
		row    string
	}{
		{99, "| 30.000 | 30.000 | 30.000 |"},
		{90, "| 30.000 | 30.000 | >30.000 |"},
		{50, "| 30.000 | >30.000 | >30.000 |"},
		{49, "| >30.000 | >30.000 | >30.000 |"},
	} {
		rows, ok := latencies("cp", &targetSamples{firstBaseline: sample(100, 100), lastObserved: sample(100+tc.finite, 200)})
		if !ok || len(rows) != 1 || rows[0].P50 != 30 || rows[0].P90 != 30 || rows[0].P99 != 30 {
			t.Fatalf("unexpected rank boundaries: %+v", rows)
		}
		raw, err := json.Marshal(rows[0])
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		for key, rank := range map[string]float64{"p50_overflow": 50, "p90_overflow": 90, "p99_overflow": 99} {
			v, present := fields[key]
			if present != (tc.finite < rank) || (present && v != true) {
				t.Fatalf("wrong overflow flag %s for %v finite observations: %s", key, tc.finite, raw)
			}
		}
		if !strings.Contains(Markdown(Report{Latencies: rows}), tc.row) {
			t.Errorf("missing overflow row %s", tc.row)
		}
	}
}

func TestRejectInconsistentServerLatency(t *testing.T) {
	const finite = `helper_seconds_bucket{le="30"}`
	const infinity = `helper_seconds_bucket{le="+Inf"}`
	const count = "helper_seconds_count"
	const sum = "helper_seconds_sum"
	for name, edit := range map[string]func(map[string]float64, map[string]float64){
		"impossible upper":   func(_, end map[string]float64) { end[sum] = 1090 },
		"impossible lower":   func(_, end map[string]float64) { end[finite] = 2 },
		"missing sum":        func(_, end map[string]float64) { delete(end, sum) },
		"missing infinity":   func(_, end map[string]float64) { delete(end, infinity) },
		"count disagreement": func(_, end map[string]float64) { end[count]++ },
		"reset":              func(_, end map[string]float64) { end[finite] = 1 },
		"bucket delta":       func(_, end map[string]float64) { end[finite] = 6 },
		"fraction":           func(_, end map[string]float64) { end[finite] = 3.5 },
		"infinite only":      func(base, end map[string]float64) { delete(base, finite); delete(end, finite) },
		"partial baseline":   func(base, _ map[string]float64) { delete(base, finite) },
		"disappeared":        func(_, end map[string]float64) { clear(end) },
	} {
		t.Run(name, func(t *testing.T) {
			base := map[string]float64{finite: 2, infinity: 4, count: 4, sum: 90}
			end := map[string]float64{finite: 4, infinity: 6, count: 6, sum: 100}
			edit(base, end)
			rep := Evaluate(RunInfo{}, []Sample{{Target: "node", Phase: PhaseBaseline, OK: true, Values: base}, {Target: "node", Phase: PhaseFinal, OK: true, Values: end}}, nil)
			if c := check(rep, "latency_evidence"); c == nil || c.Status != "fail" || len(rep.Latencies) != 0 || rep.Pass {
				t.Fatal(rep.Checks)
			}
		})
	}
}
