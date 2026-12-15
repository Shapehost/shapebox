package soak

import (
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
