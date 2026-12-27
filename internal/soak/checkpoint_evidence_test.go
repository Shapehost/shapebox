package soak

import (
	"strings"
	"testing"
	"time"
)

func TestCheckpointCycleRequiresOwnResume(t *testing.T) {
	a, b := overlapping()
	a.checkpoint, b.checkpoint, a.canary, b.canary, a.finalReserved = true, true, true, true, 1
	// A disk-only restart verification can satisfy the general canary check.
	// It cannot prove the configured suspend/resume path ran.
	restart := Event{Time: at(5), Action: ActionCanaryVerify, Step: "stop_start", Machine: "m00001", Phase: PhaseSteady, Worker: 1, Outcome: "success"}
	suspend := Event{Time: at(6), Action: "suspend", Operation: "prior", Machine: "m00001", Phase: PhaseSteady, Worker: 1, Outcome: "success"}
	resume := suspend
	resume.Time, resume.Action, resume.Operation = at(7), "resume", "next"
	verify := restart
	verify.Time, verify.Step = at(8), "checkpoint_cycle"
	peer := Event{Time: at(6), Action: "create", Machine: "m00002", Phase: PhaseSteady, Worker: 2, Outcome: "success"}
	b.events = []Event{suspend, resume, verify}
	db := writeRun(t, b)
	for name, modify := range map[string]func([]Event) []Event{
		"restart only":              func(es []Event) []Event { return nil },
		"missing suspend operation": func(es []Event) []Event { es[0].Operation = ""; return es },
		"missing resume operation":  func(es []Event) []Event { es[1].Operation = ""; return es },
		"same operation":            func(es []Event) []Event { es[1].Operation = es[0].Operation; return es },
		"orphan resume":             func(es []Event) []Event { return es[1:] },
		"failed suspend":            func(es []Event) []Event { es[0].Outcome = "failure"; return es },
		"failed resume":             func(es []Event) []Event { es[1].Outcome = "failure"; return es },
		"missing verification":      func(es []Event) []Event { return es[:2] },
		"earlier resume":            func(es []Event) []Event { es[1].Time = at(5); return es },
		"unrelated verification":    func(es []Event) []Event { es[2].Step = "stop_start"; return es },
		"different worker":          func(es []Event) []Event { es[1].Worker = 2; return es },
		"different machine":         func(es []Event) []Event { es[2].Machine = "m00002"; return es },
		"worker interruption":       func(es []Event) []Event { e := peer; e.Worker = 1; return []Event{es[0], e, es[1], es[2]} },
		"machine interruption":      func(es []Event) []Event { e := peer; e.Machine = es[0].Machine; return []Event{es[0], e, es[1], es[2]} },
		"concurrent success":        func(es []Event) []Event { return []Event{es[0], peer, es[1], es[2]} },
	} {
		t.Run(name, func(t *testing.T) {
			a.events = append([]Event{restart}, modify([]Event{suspend, resume, verify})...)
			da := writeRun(t, a)
			single, err := BuildReport(da)
			if err != nil {
				t.Fatal(err)
			}
			both, err := Combine([]string{db, da})
			if err != nil {
				t.Fatal(err)
			}
			ok := name == "concurrent success"
			for _, rep := range []Report{single, both} {
				c := check(rep, "run_checkpoint_cycles")
				if rep.Pass != ok || c == nil || c.Target != "A" || c.Status != statusOf(ok) ||
					check(rep, "run_canary_verifications").Status != "pass" || check(rep, "action_failure_ratio").Status != "pass" {
					t.Errorf("%s pass=%v checkpoint=%+v", rep.RunID, rep.Pass, c)
				}
			}
		})
	}
}

func TestCheckpointCycleRunnerEvidence(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		r, cfg := canaryRunner(t, newFakeCluster(), false)
		if !enabled {
			r.Cfg.StateCanary = nil
		}
		r.phase.Store(PhaseSteady)
		info := RunInfo{Workers: cfg.Workers, Mix: Mix{CheckpointCycle: 1}, StateCanary: enabled, SteadyStart: time.Now().UTC()}
		mustRun(t, r, "create")
		mustRun(t, r, "checkpoint_cycle")
		mustRun(t, r, "checkpoint_cycle")
		info.DrainStart = time.Now().UTC()
		events := eventsOf(t, cfg.OutputDirectory)
		if c := check(Evaluate(info, nil, events), "run_checkpoint_cycles"); c == nil || c.Status != "pass" || c.Final != 2 {
			t.Fatalf("canaries=%v checkpoint=%+v", enabled, c)
		}
	}
}

func TestSharedCheckpointCoverage(t *testing.T) {
	cycle := func(id string, minute int) []Event {
		e := Event{Time: at(minute), Phase: PhaseSteady, Worker: 1, Machine: "m00001", Outcome: "success", Action: "suspend", Operation: id + "-s"}
		f := e
		f.Action, f.Operation, f.Time = "resume", id+"-r", at(minute+1)
		g := f
		g.Action, g.Operation, g.Time, g.Step = ActionCanaryVerify, "", at(minute+2), "checkpoint_cycle"
		return []Event{e, f, g}
	}
	a, b := overlapping()
	a.checkpoint, b.checkpoint, a.canary, b.canary, a.finalReserved = true, true, true, true, 1
	a.events = cycle("early", 4) // suspend predates the shared start
	b.events = cycle("in", 5)
	da, db := writeRun(t, a), writeRun(t, b)
	one, err := BuildReport(da)
	if err != nil || one.Observation == nil || len(one.Observation.Checkpoints) != 1 || one.Observation.Checkpoints[0].Completions != 1 {
		t.Fatal("single run", err)
	}
	both, err := Combine([]string{db, da})
	if err != nil || both.Observation == nil || len(both.Observation.Checkpoints) != 2 {
		t.Fatal("combined", err)
	}
	rows := both.Observation.Checkpoints
	if rows[0].RunID != "A" || rows[0].Completions != 0 || rows[0].Longest != 5*time.Minute ||
		rows[1].Completions != 1 || !rows[1].From.Equal(at(7)) || !rows[1].To.Equal(at(10)) ||
		!strings.Contains(Markdown(both), "| A | true | 0 | false | false | 5m0s |") {
		t.Fatal(rows)
	}
	both.RequireCheckpointCoverage(5 * time.Minute)
	if both.Pass || check(both, "checkpoint_coverage").Status != "fail" {
		t.Fatal("peer covered missing cycles")
	}
	for _, d := range []time.Duration{3 * time.Minute, 3*time.Minute - time.Nanosecond} {
		rep := Report{Pass: true, Observation: &ObservationWindow{Checkpoints: rows[1:]}}
		rep.RequireCheckpointCoverage(d)
		if rep.Pass != (d == 3*time.Minute) {
			t.Fatal(d, rep.Checks)
		}
	}
	coverage := func(events []Event, canary bool) CheckpointCoverage {
		return checkpointCoverage(recordedRun{info: RunInfo{Workers: 2, StateCanary: canary}, events: events}, at(5), at(10))
	}
	if coverage(cycle("end", 8), true).Completions != 0 || coverage(cycle("missing", 5)[:2], true).Completions != 0 ||
		coverage(cycle("plain", 5)[:2], false).Completions != 1 {
		t.Fatal("wrong completion boundary")
	}
	repeated := coverage(append(cycle("id", 5), cycle("id", 7)...), true)
	rep := Report{Pass: true, Observation: &ObservationWindow{Checkpoints: []CheckpointCoverage{repeated}}}
	rep.RequireCheckpointCoverage(5 * time.Minute)
	if !repeated.ReusedOperation || rep.Pass {
		t.Fatal("replayed operations", repeated)
	}
	later := cycle("later", 7)
	for i := range later {
		later[i].Worker = 2
		later[i].Machine = "m00002"
	}
	earlier := cycle("earlier", 5)
	earlier[2].Time = at(6)
	if row := coverage(append(later, earlier...), true); row.TimeRegression || row.Completions != 2 || row.Longest != 3*time.Minute || !row.From.Equal(at(6)) {
		t.Fatal(row)
	}
	for _, mode := range []string{"worker", "machine"} {
		second := cycle("second", 5)
		for i := range second {
			if mode == "worker" {
				second[i].Machine = "m00002"
			} else {
				second[i].Worker = 2
			}
		}
		reversed := coverage(append(cycle("first", 7), second...), true)
		report := Report{Pass: true, Observation: &ObservationWindow{Checkpoints: []CheckpointCoverage{reversed}}}
		report.RequireCheckpointCoverage(5 * time.Minute)
		if !reversed.TimeRegression || report.Pass {
			t.Fatal(mode, reversed)
		}
	}
	other := cycle("two", 5)
	for i := range other {
		other[i].Worker = 2
		other[i].Machine = "m00002"
	}
	if row := coverage(append(cycle("one", 5), other...), true); row.Completions != 1 || row.ReusedOperation || row.TimeRegression {
		t.Fatal(row)
	}
}
