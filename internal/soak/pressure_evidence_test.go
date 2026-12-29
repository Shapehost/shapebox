package soak

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type pressureGuest struct {
	*fakeCluster
	exit int
}

func (g pressureGuest) Exec(context.Context, string, []string, time.Duration) (int, error) {
	return g.exit, nil
}

func TestStoragePressureRunnerEvidence(t *testing.T) {
	for _, code := range []int{0, 1} {
		r, cfg := drainRunner(t, pressureGuest{newFakeCluster(), code}, false, map[string]string{"source": "running"}, nil)
		r.Rand = func(int) int { return 0 }
		r.phase.Store(PhaseSteady)
		info := RunInfo{Workers: cfg.Workers, Mix: cfg.Mix, SteadyStart: time.Now().UTC()}
		if !r.runAction(t.Context(), 1, "storage_pressure") {
			t.Fatal("pressure command did not run")
		}
		info.DrainStart = time.Now().UTC()
		events := eventsOf(t, cfg.OutputDirectory)
		if len(events) != 1 || events[0].Outcome != map[int]string{0: "success", 1: "failure"}[code] {
			t.Fatalf("exit %d events %+v", code, events)
		}
		if c := check(Evaluate(info, nil, events), "run_storage_pressure"); c == nil || c.Status != statusOf(code == 0) {
			t.Errorf("exit %d pressure=%+v", code, c)
		}
	}
}

func TestStoragePressureRequiresOwnSteadyWrite(t *testing.T) {
	// B continues after A drains. A late write could look in bounds if
	// judged by the combined interval instead of the individual run.
	a, b := overlapping()
	a.pressure, b.pressure, a.finalReserved = true, true, 1
	create := Event{Time: at(3), Phase: PhaseSteady, Action: "create", Machine: "m00001", Worker: 1, Outcome: "success"}
	write := Event{Time: at(7), Phase: PhaseSteady, Action: "storage_pressure", Machine: "m00001", Worker: 2, Outcome: "success", Seconds: 1}
	b.events = []Event{write}
	db := writeRun(t, b)
	for name, change := range map[string]func(*Event){
		"missing":                 nil,
		"other action":            func(e *Event) { e.Action = "session" },
		"failed within tolerance": func(e *Event) { e.Outcome, e.Error = "failure", "exec" },
		"error on success":        func(e *Event) { e.Error = "exec" },
		"before steady":           func(e *Event) { e.Time = at(1) },
		"after drain":             func(e *Event) { e.Time = at(11) },
		"wrong phase":             func(e *Event) { e.Phase = PhaseDrain },
		"missing machine":         func(e *Event) { e.Machine = "" },
		"invalid machine":         func(e *Event) { e.Machine = "m00000" },
		"session worker":          func(e *Event) { e.Worker = -1 },
		"drain worker":            func(e *Event) { e.Worker = 0 },
		"unknown worker":          func(e *Event) { e.Worker = 3 },
		"canary step":             func(e *Event) { e.Step = "checkpoint_cycle" },
		"operation":               func(e *Event) { e.Operation = "op" },
		"valid":                   func(*Event) {},
	} {
		t.Run(name, func(t *testing.T) {
			a.events = []Event{create}
			if change != nil {
				e := write
				change(&e)
				a.events = append(a.events, e)
			}
			da := writeRun(t, a)
			single, err := BuildReport(da)
			if err != nil {
				t.Fatal(err)
			}
			both, err := Combine([]string{db, da})
			if err != nil {
				t.Fatal(err)
			}
			ok := name == "valid"
			wantCount := 0.0
			if ok {
				wantCount = 1
			}
			for _, rep := range []Report{single, both} {
				c := check(rep, "run_storage_pressure")
				if rep.Pass != ok || c == nil || c.Target != "A" || c.Status != statusOf(ok) ||
					c.Final != wantCount || check(rep, "action_failure_ratio").Status != "pass" {
					t.Errorf("%s pass=%v pressure=%+v", rep.RunID, rep.Pass, c)
				}
			}
		})
	}
}

func TestStoragePressureOnlyRequiredForEnabledRuns(t *testing.T) {
	a, b := overlapping()
	b.pressure = true
	b.events = []Event{{Time: at(6), Phase: PhaseSteady, Action: "storage_pressure", Machine: "m00001", Worker: 1, Outcome: "success"}}
	rep, err := Combine([]string{writeRun(t, a), writeRun(t, b)})
	if err != nil {
		t.Fatal(err)
	}
	if c := check(rep, "run_storage_pressure"); !rep.Pass || c == nil || c.Target != "B" || c.Status != "pass" {
		t.Fatalf("unexpected verdict: pass=%v pressure=%+v", rep.Pass, c)
	}
}

func TestPressureCommandChecksLengthAfterSuccessfulWrite(t *testing.T) {
	// Replace dd with a controlled exit. Exercise the exact shell predicate
	// using sparse files, without writing hundreds of MiB in unit tests.
	dir := t.TempDir()
	path := filepath.Join(dir, "pressure with spaces")
	if err := os.WriteFile(filepath.Join(dir, "dd"), []byte("#!/bin/sh\nexit \"$DD_EXIT\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	argv := defaultPressureCommand()
	if argv[len(argv)-1] != "/var/tmp/agents-cloud-soak.fill" {
		t.Fatal(argv)
	}
	argv[len(argv)-1] = path
	for _, tc := range []struct {
		size int64
		exit string
		ok   bool
	}{
		{256 << 20, "0", true}, {256 << 20, "1", false}, {(256 << 20) - 1, "0", false}, {(256 << 20) + 1, "0", false},
	} {
		if err := os.Truncate(path, tc.size); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "DD_EXIT=" + tc.exit}
		if err := cmd.Run(); (err == nil) != tc.ok {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}

func TestPressureCoverageIncludesSteadyEdges(t *testing.T) {
	info := RunInfo{Workers: 2, SteadyStart: at(1), DrainStart: at(11), PressureSizeCheck: true}
	event := func(minute int) Event {
		return Event{Time: at(minute), Phase: PhaseSteady, Action: "storage_pressure", Machine: "m00001", Worker: 1, Outcome: "success"}
	}
	failed := event(6)
	failed.Outcome = "failure"
	for _, tc := range []struct {
		events []Event
		gap    string
	}{
		{nil, "10m0s"}, {[]Event{event(10), failed, event(2)}, "8m0s"},
		{[]Event{event(10), event(8)}, "7m0s"}, {[]Event{event(3), event(2)}, "8m0s"},
	} {
		c := runPressureCheck(info, tc.events)
		if !strings.Contains(c.Detail, tc.gap) || strings.Contains(c.Detail, "268435456") != (len(tc.events) > 0) {
			t.Fatalf("%+v", c)
		}
	}
	info.PressureSizeCheck = false
	if c := runPressureCheck(info, []Event{event(4)}); strings.Contains(c.Detail, "268435456") {
		t.Fatal("custom or historical command credited with a size check")
	}
}

func TestPressureSharedWindow(t *testing.T) {
	a, b := overlapping()
	record := func(run fakeRun, ends ...int) recordedRun {
		info := RunInfo{RunID: run.id, Workers: 2, MaxMachines: 2, Mix: Mix{StoragePressure: 1}, PressureSizeCheck: true, Started: at(run.started), SteadyStart: at(run.steady), DrainStart: at(run.drain), Finished: at(run.finished), Duration: Duration{at(run.drain).Sub(at(run.steady))}, Targets: []string{"cp"}}
		r := recordedRun{info: info, samples: []Sample{{Time: at(6), Target: "cp", Phase: PhaseSteady, OK: true, Values: map[string]float64{"count": 1}}}}
		for _, end := range ends {
			offset := at(end).Sub(info.SteadyStart).Nanoseconds()
			r.events = append(r.events, Event{Time: at(end), Phase: PhaseSteady, Action: "storage_pressure", Worker: 1, Machine: "m00001", Outcome: "success", Seconds: 1, ClientWindow: &ClientWindow{Start: offset - int64(time.Second), End: offset}})
		}
		return r
	}
	// The intersection is [5,10). An earlier and an end-boundary
	// completion do not extend the shared sequence.
	for _, name := range []string{"exact", "mixed", "mixed_conflict", "tight", "peer_only", "failed", "legacy", "overlap", "bad_duration", "duplicate_time"} {
		t.Run(name, func(t *testing.T) {
			first := record(a, 4, 6, 8, 10)
			peer := record(b, 6, 8)
			gap := 2 * time.Minute
			switch name {
			case "tight":
				gap--
			case "mixed", "mixed_conflict":
				first.info.Mix.Snapshot = 1
				wait := waitEvent(at(a.steady), 2, 3*time.Minute, 5*time.Minute)
				if name == "mixed_conflict" {
					wait.Machine = "m00001"
				}
				first.events = append(first.events, wait)
			case "peer_only":
				first = record(a, 4, 10)
			case "failed":
				first.events[2].Outcome = "failure"
			case "legacy":
				first.events[1].ClientWindow = nil
			case "bad_duration":
				first.events[1].Seconds = 2
			case "overlap":
				first.events = append(first.events, first.events[1])
			case "duplicate_time":
				dup := first.events[1]
				dup.Worker = 2
				dup.Machine = "m00002"
				first.events = append(first.events, dup)
			}
			first.events[0].Time = first.events[0].Time.Add(time.Nanosecond)
			r := Report{Pass: true, Observation: observationWindow([]recordedRun{first, peer})}
			r.RequirePressureCoverage(gap)
			want := name == "exact" || name == "duplicate_time" || name == "mixed"
			if r.Pass != want || len(r.Checks) != 2 || r.Checks[0].Status != statusOf(want) || r.Checks[1].Status != statusOf(name != "tight") {
				t.Fatal(r.Checks)
			}
			if want {
				row := r.Observation.Pressure[0]
				if row.MaxLocalClockDifference != time.Nanosecond || row.Completions != 2 || row.Longest != gap || row.From != at(6) || row.To != at(8) || !row.SizeChecked {
					t.Fatal(row)
				}
			}
		})
	}
}
