package soak

import "testing"

func TestCanaryMustBelongToItsOwnSteadyWorkload(t *testing.T) {
	// Use synthetic 72-hour timestamps. B runs for an extra hour so
	// the late A event is inside the combined interval, but outside A's.
	const minutes = 72 * 60
	valid := Event{Time: at(100), Phase: PhaseSteady, Action: ActionCanaryVerify, Step: "checkpoint_cycle", Machine: "m00001", Outcome: "success"}
	for name, change := range map[string]func(*Event){
		"before steady":     func(e *Event) { e.Time = at(1) },
		"after drain":       func(e *Event) { e.Time = at(minutes + 3) },
		"wrong phase":       func(e *Event) { e.Phase = PhaseDrain },
		"unknown step":      func(e *Event) { e.Step = "create" },
		"invalid machine":   func(e *Event) { e.Machine = "m00000" },
		"missing machine":   func(e *Event) { e.Machine = "" },
		"conflicting error": func(e *Event) { e.Error = "timeout" },
	} {
		t.Run(name, func(t *testing.T) {
			a, b := overlapping()
			a.canary, b.canary = true, true
			a.drain, a.final, a.finished, a.finalReserved = minutes+2, []int{minutes + 4}, minutes+5, 1
			b.drain, b.final, b.finished, b.finalReserved = minutes+65, []int{minutes + 67}, minutes+68, 1
			invalid := valid
			change(&invalid)
			a.events = []Event{{Time: at(5), Phase: PhaseSteady, Action: "create", Machine: "m00001", Outcome: "success"}, invalid}
			b.events = []Event{valid}
			da, db := writeRun(t, a), writeRun(t, b)
			single, err := BuildReport(da)
			if err != nil {
				t.Fatal(err)
			}
			both, err := Combine([]string{db, da})
			if err != nil {
				t.Fatal(err)
			}
			// Timing and contradictory outcomes also invalidate the run.
			// Machine and lifecycle semantics remain canary-specific.
			wantRecorded := "fail"
			switch name {
			case "unknown step", "invalid machine", "missing machine":
				wantRecorded = "pass"
			}
			for _, rep := range []Report{single, both} {
				c := check(rep, "run_canary_verifications")
				if rep.Pass || c == nil || c.Target != "A" || c.Status != "fail" || c.Final != 0 || check(rep, "recorded_run").Status != wantRecorded {
					t.Errorf("unexpected verification verdict: pass=%v check=%+v recorded=%+v", rep.Pass, c, check(rep, "recorded_run"))
				}
			}
			a.events[1] = valid
			da = writeRun(t, a)
			if rep, err := Combine([]string{da, db}); err != nil || !rep.Pass {
				t.Fatalf("valid control: %v\n%s", err, Markdown(rep))
			}
		})
	}
}

func TestCanarySuccessCannotHideTypedLoss(t *testing.T) {
	a, _ := overlapping()
	a.canary, a.finalReserved = true, 1
	v := Event{Time: at(3), Phase: PhaseSteady, Action: ActionCanaryVerify, Step: "stop_start", Machine: "m00001", Outcome: "success"}
	a.events = []Event{v, v}
	a.events[1].Error = "state_disk_changed"
	rep, err := BuildReport(writeRun(t, a))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Pass || check(rep, "state_loss").Status != "fail" || rep.StateLoss.Verified != 1 || rep.StateLoss.ByKind[StateDiskChanged] != 1 {
		t.Fatalf("contradictory outcome hid a loss: %+v", rep.StateLoss)
	}
}
