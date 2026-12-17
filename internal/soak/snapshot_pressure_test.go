package soak

import (
	"strings"
	"testing"
	"time"
)

func TestRequireSnapshotPressureOverlap(t *testing.T) {
	a, b := overlapping()
	a.finalReserved = a.baselineReserved
	a.snapshot, a.pressure = true, true
	a.events = []Event{
		waitEvent(at(a.steady), 1, time.Minute, 5*time.Minute),
		waitEvent(at(a.steady), 2, 2*time.Minute, 6*time.Minute),
		pressureEvent(at(a.steady), 3, 2*time.Minute, 4*time.Minute),
	}
	da := writeRun(t, a)
	one, err := BuildReport(da)
	if err != nil {
		t.Fatal(err)
	}
	one.RequireSnapshotPressureOverlap()
	const name = "run_snapshot_pressure_overlap"
	if c := check(one, name); !one.Pass || c == nil || c.Status != "pass" || c.Target != a.id {
		t.Fatal(one.Checks)
	}

	// Only A has a snapshot workload. The shared interval starts three
	// minutes into A's run, leaving one minute of its pressure overlap.
	together := func(x, y fakeRun) Report {
		t.Helper()
		r, err := Combine([]string{writeRun(t, y), writeRun(t, x)})
		if err != nil {
			t.Fatal(err)
		}
		if !r.Pass || check(r, name) != nil {
			t.Fatal(r.Checks)
		}
		r.RequireSnapshotPressureOverlap()
		return r
	}
	r := together(a, b)
	if c := check(r, name); !r.Pass || c == nil || c.Target != a.id || !strings.Contains(c.Detail, "1m0s") {
		t.Fatal(r.Checks)
	}
	b.snapshot, b.pressure = true, true
	b.events = []Event{pressureEvent(at(b.steady), 3, 0, time.Minute)}
	r = together(a, b)
	last := r.Checks[len(r.Checks)-1]
	if r.Pass || last.Target != b.id || last.Status != "fail" || check(r, name).Status != "pass" {
		t.Fatal(r.Checks)
	}
	b.events = append(b.events, waitEvent(at(b.steady), 1, 0, time.Minute), waitEvent(at(b.steady), 2, 0, time.Minute))
	if r = together(a, b); !r.Pass {
		t.Fatal(r.Checks)
	}
	a.events[2] = pressureEvent(at(a.steady), 3, 2*time.Minute, 3*time.Minute)
	if r = together(a, b); r.Pass || check(r, name).Status != "fail" || r.SnapshotWaits[0].OverlapDuringPressure == 0 {
		t.Fatal("full-run timing credited at shared boundary", r.Checks)
	}
}

func TestSnapshotPressureIncompleteEvidence(t *testing.T) {
	const name = "run_snapshot_pressure_overlap"
	for scenario, change := range map[string]func(*Report){
		"blank runner":               func(r *Report) { r.SnapshotWaits[0].RunID = "" },
		"duplicate full runner":      func(r *Report) { r.SnapshotWaits = append(r.SnapshotWaits, r.SnapshotWaits[0]) },
		"contradictory full peak":    func(r *Report) { r.SnapshotWaits[0].Peak = 3 },
		"contradictory full overlap": func(r *Report) { r.SnapshotWaits[0].OverlapDuringPressure = 2 * time.Second },
		"no workload":                func(r *Report) { r.SnapshotWaits = nil },
		"no window":                  func(r *Report) { r.Observation = nil },
		"no shared row":              func(r *Report) { r.Observation.SnapshotWaits = nil },
		"unexpected runner":          func(r *Report) { r.Observation.SnapshotWaits[0].RunID = "B" },
		"duplicate runner":           func(r *Report) { r.Observation.SnapshotWaits = append(r.Observation.SnapshotWaits, r.SnapshotWaits[0]) },
		"missing timing":             func(r *Report) { r.Observation.SnapshotWaits[0].Status = "unavailable" },
		"contradiction":              func(r *Report) { r.SnapshotWaits[0].Status = "inconsistent" },
		"one wait":                   func(r *Report) { r.Observation.SnapshotWaits[0].Waits = 1 },
		"outside window":             func(r *Report) { r.Observation.SnapshotWaits[0].Overlap = 2 * time.Minute },
		"zero overlap":               func(r *Report) { r.Observation.SnapshotWaits[0].OverlapDuringPressure = 0 },
		"failed budget": func(r *Report) {
			r.Pass = false
			r.Checks = []Check{{Name: "run_snapshot_budget", Target: "A", Status: "fail"}}
		},
	} {
		t.Run(scenario, func(t *testing.T) {
			w := SnapshotWaits{RunID: "A", Status: "measured", Waits: 2, Peak: 2, DuringPressure: 2, Overlap: time.Second, OverlapDuringPressure: time.Second}
			r := Report{Pass: true, SnapshotWaits: []SnapshotWaits{w}, Observation: &ObservationWindow{
				Start: at(0), End: at(1), Shared: time.Minute, SnapshotWaits: []SnapshotWaits{w},
			}}
			change(&r)
			r.RequireSnapshotPressureOverlap()
			if r.Pass || check(r, name) == nil {
				t.Fatal(r.Checks)
			}
		})
	}
}
