package soak

import (
	"context"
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
