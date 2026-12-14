package soak

import (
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
