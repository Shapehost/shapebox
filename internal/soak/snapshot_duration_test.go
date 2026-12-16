package soak

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func waitEvent(origin time.Time, worker int, start, end time.Duration) Event {
	return Event{Time: origin.Add(end), Phase: PhaseSteady, Action: "snapshot_create", Worker: worker,
		Machine: fmt.Sprintf("m%05d", worker), Operation: fmt.Sprintf("%032x", worker), Outcome: "success",
		Seconds: (end - start).Seconds(), ClientWindow: &ClientWindow{int64(start), int64(end)}}
}

func pressureEvent(origin time.Time, worker int, start, end time.Duration) Event {
	e := waitEvent(origin, worker, start, end)
	e.Action, e.Operation = "storage_pressure", ""
	return e
}

func TestSnapshotOverlapDuration(t *testing.T) {
	info := RunInfo{Workers: 5, MaxMachines: 5, SteadyStart: at(0), DrainStart: at(1), Mix: Mix{Snapshot: 1, StoragePressure: 1}}
	// Three waits, two pressure commands. The intervals [2,8) and [3,7)
	// each count once, including when several pairs or commands overlap.
	events := []Event{
		waitEvent(at(0), 1, 0, 8),
		pressureEvent(at(0), 5, 5, 7),
		waitEvent(at(0), 2, 2, 9),
		waitEvent(at(0), 3, 4, 6),
		pressureEvent(at(0), 4, 3, 6),
	}
	got := snapshotWaits(info, events)
	if got.Status != "measured" || got.Peak != 3 || got.DuringPressure != 3 || got.Overlap != 6 || got.OverlapDuringPressure != 4 {
		t.Fatal(got)
	}
	// The five-way overlap ends before the reported interval, but still
	// invalidates the run when the fleet could hold only four machines.
	limited := info
	limited.MaxMachines = 4
	if got := snapshotWaitsBetween(limited, events, 6, 8); got.Status != "inconsistent" || got.Overlap != 0 {
		t.Fatal(got)
	}
	clipped := snapshotWaitsBetween(info, events, 6, 8)
	if clipped.Peak != 2 || clipped.Waits != 2 || clipped.Overlap != 2 || clipped.OverlapDuringPressure != 1 {
		t.Fatal(clipped)
	}
	onlyOne := snapshotWaitsBetween(info, events, 8, 9)
	if onlyOne.Waits != 1 || onlyOne.Peak != 1 || onlyOne.Overlap != 0 || onlyOne.DuringPressure != 0 {
		t.Fatal(onlyOne)
	}
	after := snapshotWaitsBetween(info, events, 9, 10)
	if after.Status != "measured" || after.Waits != 0 || after.Peak != 0 || after.Overlap != 0 {
		t.Fatal(after)
	}
	events[2].Outcome = "failure"
	if got := snapshotWaits(info, events); got.Overlap != 2 || got.OverlapDuringPressure != 2 {
		t.Fatal(got)
	}
	events[2].Outcome = "success"
	events[3].Machine = events[0].Machine
	if got := snapshotWaitsBetween(info, events, 6, 8); got.Status != "inconsistent" || got.Overlap != 0 {
		t.Fatal(got)
	}
}

func TestSnapshotOverlapInsideShared72Hours(t *testing.T) {
	a, b := soakPair()
	// A starts three minutes before B. Only the last minute of A's
	// two-minute overlap is shared. Its write ends at the boundary.
	a.drain, a.final, a.finished = b.drain, b.final, b.finished
	a.snapshot, a.pressure, b.snapshot = true, true, true
	a.events = []Event{
		waitEvent(at(a.steady), 1, time.Minute, 4*time.Minute),
		waitEvent(at(a.steady), 2, 2*time.Minute, 5*time.Minute),
		pressureEvent(at(a.steady), 3, 2*time.Minute, 3*time.Minute),
	}
	b.events = []Event{waitEvent(at(b.steady), 1, 0, 2*time.Minute)}
	write := func(r fakeRun) string {
		dir := writeRun(t, r)
		editSamples(t, dir, func(samples []Sample) []Sample {
			out := samples[:3:3]
			for i := 1; i <= 72; i++ {
				s := samples[2]
				s.Time = at(b.steady + i*60)
				out = append(out, s)
			}
			return append(out, samples[3])
		})
		return dir
	}
	da, db := write(a), write(b)
	one, err := BuildReport(da)
	if err != nil {
		t.Fatal(err)
	}
	if one.Observation == nil || len(one.Observation.SnapshotWaits) != 1 || one.Observation.SnapshotWaits[0] != one.SnapshotWaits[0] {
		t.Fatal("missing standalone timing")
	}
	rep, err := Combine([]string{db, da})
	if err != nil {
		t.Fatal(err)
	}
	rep.Require72HourCoverage(time.Hour)
	if !rep.Pass || rep.Observation == nil || rep.Observation.Shared != 72*time.Hour || len(rep.Observation.SnapshotWaits) != 2 {
		t.Fatalf("shared timing missing: %+v", rep.Checks)
	}
	x, y := rep.Observation.SnapshotWaits[0], rep.Observation.SnapshotWaits[1]
	if rep.SnapshotWaits[0].Overlap != 2*time.Minute || rep.SnapshotWaits[0].OverlapDuringPressure != time.Minute ||
		x.RunID != "A" || x.Overlap != time.Minute || x.OverlapDuringPressure != 0 ||
		y.RunID != "B" || y.Peak != 1 || y.Overlap != 0 {
		t.Fatal(rep.SnapshotWaits, x, y)
	}
	if md := Markdown(rep); !strings.Contains(md, "| Shared window | A | 2 | 2 | 0 | 1m0s | 0s | 0s | measured |") || strings.Contains(md, a.events[0].Operation) {
		t.Fatal("shared overlap missing or private operation exposed")
	}
}
