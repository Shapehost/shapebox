package soak

import (
	"strings"
	"testing"
	"time"
)

func TestSnapshotWaitEvidence(t *testing.T) {
	info := RunInfo{Workers: 3, MaxMachines: 3, RunID: "a", SteadyStart: at(1), DrainStart: at(11), Mix: Mix{Snapshot: 1, StoragePressure: 1}}
	first := Event{Time: at(6), Phase: PhaseSteady, Action: "snapshot_create", Machine: "m00001", Worker: 1, Outcome: "success", Operation: strings.Repeat("a", 32), Seconds: 300, ClientWindow: &ClientWindow{int64(time.Minute), 5 * int64(time.Minute)}}
	other := Event{Time: at(8), Phase: PhaseSteady, Action: "snapshot_create", Machine: "m00002", Worker: 2, Outcome: "success", Operation: strings.Repeat("b", 32), Seconds: 360, ClientWindow: &ClientWindow{4 * int64(time.Minute), 7 * int64(time.Minute)}}
	write := Event{Time: at(7), Phase: PhaseSteady, Action: "storage_pressure", Machine: "m00003", Worker: 3, Outcome: "success", Seconds: 180, ClientWindow: &ClientWindow{3 * int64(time.Minute), 6 * int64(time.Minute)}}
	for _, tc := range []struct {
		plain, restore, slots int
		want                  string
	}{
		{1, 0, 2, "inconsistent"},
		{1, 0, 3, "measured"},
		{0, 1, 4, "inconsistent"},
		{0, 1, 5, "measured"},
		{1, 1, 3, "measured"},
	} {
		run := info
		run.Mix.Snapshot, run.Mix.SnapshotRestore = tc.plain, tc.restore
		run.MaxMachines = tc.slots
		got := snapshotWaits(run, []Event{write, first, other})
		if got.Status != tc.want || (tc.want == "inconsistent" && (got.Peak != 0 || got.DuringPressure != 0)) {
			t.Errorf("%+v: %+v", tc, got)
		}
	}
	for name, change := range map[string]func(*Event){
		"same worker":         func(e *Event) { e.Worker = 1 },
		"same machine":        func(e *Event) { e.Machine = first.Machine },
		"duplicate operation": func(e *Event) { e.Operation = first.Operation },
		"before steady":       func(e *Event) { e.Seconds = 421 },
		"duration":            func(e *Event) { e.Seconds = 1 },
		"negative":            func(e *Event) { e.ClientWindow = &ClientWindow{-1, int64(time.Minute)} },
		"after drain":         func(e *Event) { e.ClientWindow = &ClientWindow{9 * int64(time.Minute), 11 * int64(time.Minute)} },
		"contradiction":       func(e *Event) { e.Error = "timeout" },
		"third machine busy":  func(e *Event) { e.Machine = write.Machine },
	} {
		e := other
		change(&e)
		if got := snapshotWaits(info, []Event{write, first, e}); got.Status != "inconsistent" || got.Peak != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	legacy := other
	legacy.ClientWindow = nil
	if got := snapshotWaits(info, []Event{first, legacy}); got.Status != "unavailable" {
		t.Fatal(got)
	}
	// Admission may overlap the previous readiness wait. Their waits touch only.
	adjacent := other
	adjacent.ClientWindow = &ClientWindow{5 * int64(time.Minute), 7 * int64(time.Minute)}
	if got := snapshotWaits(info, []Event{first, adjacent}); got.Status != "measured" || got.DuringPressure != 0 || got.Peak != 1 || got.Overlap != 0 {
		t.Fatalf("admission counted as pressure or wait: %+v", got)
	}
	for _, reuse := range []string{"worker", "machine", "slot"} {
		run, next := info, adjacent
		switch reuse {
		case "worker":
			next.Worker = first.Worker
		case "machine":
			next.Machine = first.Machine
		case "slot":
			run.MaxMachines = 2
		}
		if got := snapshotWaits(run, []Event{next, first, write}); got.Status != "inconsistent" {
			t.Errorf("overlapping admission on %s: %+v", reuse, got)
		}
		next.Seconds = 120
		if got := snapshotWaits(run, []Event{next, first, write}); got.Status != "measured" || got.Peak != 1 {
			t.Errorf("adjacent admission on %s: %+v", reuse, got)
		}
	}
	if got := snapshotWaits(info, []Event{adjacent, first, write}); got.Peak != 1 || got.DuringPressure != 1 {
		t.Fatal(got)
	}
	a, b := overlapping()
	a.snapshot, a.pressure, b.snapshot = true, true, true
	a.events = []Event{other, write, first}
	b.events = []Event{first}
	for _, run := range []fakeRun{a, b} {
		for i, event := range run.events {
			run.events[i].Time = at(run.steady).Add(time.Duration(event.ClientWindow.End))
		}
	}
	da, db := writeRun(t, a), writeRun(t, b)
	one, err := BuildReport(da)
	if err != nil {
		t.Fatal(err)
	}
	both, err := Combine([]string{db, da})
	if err != nil {
		t.Fatal(err)
	}
	if len(one.SnapshotWaits) != 1 || len(both.SnapshotWaits) != 2 {
		t.Fatal(one.SnapshotWaits, both.SnapshotWaits)
	}
	x, y := both.SnapshotWaits[0], both.SnapshotWaits[1]
	if x.MaxLocalClockDifference != 0 || y.MaxLocalClockDifference != 0 || x != one.SnapshotWaits[0] || x.Peak != 2 || x.DuringPressure != 2 || y.Peak != 1 || y.DuringPressure != 0 {
		t.Fatal(x, y)
	}
	if md := Markdown(both); !strings.Contains(md, "Client snapshot waits") || strings.Contains(md, first.Operation) {
		t.Fatal("missing or unredacted summary")
	}
}

func TestSnapshotLocalClockDifference(t *testing.T) {
	a, b := overlapping()
	a.snapshot, a.pressure = true, true
	start := at(a.steady)
	for _, shifts := range [][2]time.Duration{{time.Second, -time.Millisecond}, {-time.Second, time.Millisecond}, {0, time.Second}, {0, -time.Second}} {
		a.events = []Event{
			waitEvent(start, 1, time.Minute, 5*time.Minute),
			pressureEvent(start, 2, 0, time.Minute),
		}
		a.events[0].Time = a.events[0].Time.Add(shifts[0])
		// Pressure ends before the common window. Its timing still
		// matters when converting wall boundaries to local offsets.
		a.events[1].Time = a.events[1].Time.Add(shifts[1])
		r, err := Combine([]string{writeRun(t, a), writeRun(t, b)})
		if err != nil {
			t.Fatal(err)
		}
		for _, rows := range [][]SnapshotWaits{r.SnapshotWaits, r.Observation.SnapshotWaits} {
			if len(rows) != 1 || rows[0].Status != "measured" || rows[0].MaxLocalClockDifference != time.Second {
				t.Fatal(rows)
			}
		}
		if !strings.Contains(Markdown(r), "Max local clock difference") {
			t.Fatal("missing clock diagnostic")
		}
	}
}
