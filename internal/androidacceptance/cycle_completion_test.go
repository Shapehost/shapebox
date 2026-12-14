package androidacceptance

import (
	"context"
	"maps"
	"slices"
	"testing"
)

func TestResumeSwipeMustPreserveTapState(t *testing.T) {
	for _, faultAt := range []int{1, 100} {
		r := run(t, map[string]int{"resume_swipe_taps": faultAt}, 100)
		if r.Passed || len(r.Cycles) != faultAt || r.Cycles[faultAt-1].Passed || !failedIDs(r)["M0-10.input_after_resume"] || r.Teardown["passed"] != true {
			t.Errorf("extra tap at cycle %d: passed=%t attempted=%d failures=%v teardown=%v", faultAt, r.Passed, len(r.Cycles), r.Failures, r.Teardown["passed"])
		}
	}
}

// A positive report must still be a complete accounting of the cycles
// performed. Mutate evidence only, without introducing a failed assertion.
func TestHundredCycleReportRequiresCompleteEvidence(t *testing.T) {
	control := run(t, nil, 100)
	if !control.Passed {
		t.Fatal(control.Failures)
	}
	for name, damage := range map[string]func(*Report){
		"reordered resumes": func(r *Report) {
			a, b := &r.Cycles[48].ResumeOperationID, &r.Cycles[49].ResumeOperationID
			*a, *b = *b, *a
		},
		"premature teardown": func(r *Report) {
			r.Assertions = append([]Assertion{{ID: "teardown.leaks", Passed: true}}, r.Assertions...)
		},
		"repeated resume": func(r *Report) { r.Cycles[99].ResumeOperationID = r.Cycles[0].ResumeOperationID },
		"missing resume":  func(r *Report) { r.Cycles[48].ResumeOperationID = "" },
		"missing middle runtime scan": func(r *Report) {
			ops := slices.Clone(r.Teardown["operations"].([]string))
			r.Teardown["operations"] = slices.DeleteFunc(ops, func(s string) bool { return s == r.Cycles[49].ResumeOperationID })
		},
		"duplicate scan": func(r *Report) {
			ops := slices.Clone(r.Teardown["operations"].([]string))
			r.Teardown["operations"] = append(ops, ops[0])
		},
		"scan before cleanup": func(r *Report) {
			for i, a := range r.Assertions {
				if a.ID == "teardown.checkpoint_delete" {
					r.Assertions[i].ID = "teardown.leaks"
				}
				if a.ID == "teardown.leaks" {
					r.Assertions[i].ID = "teardown.checkpoint_delete"
				}
			}
		},
		"missing last cycle":        func(r *Report) { r.Cycles = r.Cycles[:99] },
		"duplicate cycle number":    func(r *Report) { r.Cycles[99].Cycle = 99 },
		"repeated older checkpoint": func(r *Report) { r.Cycles[99].CheckpointID = r.Cycles[0].CheckpointID },
		"failed cycle":              func(r *Report) { r.Cycles[99].Passed = false },
		"contradictory status":      func(r *Report) { r.Cycles[0].Failures = []string{"lost state"} },
		"missing clock":             func(r *Report) { r.Cycles[99].ClockSkewMS = nil },
		"missing final input": func(r *Report) {
			r.Assertions = slices.DeleteFunc(r.Assertions, func(a Assertion) bool { return a.Cycle == 100 && a.ID == "M0-10.input_after_resume" })
		},
		"moved collection": func(r *Report) {
			for i, a := range r.Assertions {
				if a.Cycle == 100 && a.ID == "M0-10.collect" {
					r.Assertions[i].Cycle = 99
				}
			}
		},
		"missing frame sample": func(r *Report) {
			r.samples["checkpoint_resume_to_frame"] = r.samples["checkpoint_resume_to_frame"][:99]
		},
		"extra collection sample": func(r *Report) {
			r.samples["checkpoint_collect"] = append(slices.Clone(r.samples["checkpoint_collect"]), 1)
		},
		"no operations": func(r *Report) { delete(r.Teardown, "operations") },
		"missing final runtime scan": func(r *Report) {
			ops := r.Teardown["operations"].([]string)
			r.Teardown["operations"] = ops[:len(ops)-1]
		},
		"missing cleanup assertion": func(r *Report) {
			r.Assertions = slices.DeleteFunc(r.Assertions, func(a Assertion) bool { return a.ID == "teardown.checkpoint_delete" })
		},
		"missing leak assertion": func(r *Report) {
			r.Assertions = slices.DeleteFunc(r.Assertions, func(a Assertion) bool { return a.ID == "teardown.leaks" })
		},
		"teardown incomplete": func(r *Report) { delete(r.Teardown, "passed") },
	} {
		t.Run(name, func(t *testing.T) {
			r := *control
			r.Cycles = slices.Clone(control.Cycles)
			r.Assertions = slices.Clone(control.Assertions)
			r.samples = maps.Clone(control.samples)
			r.Teardown = maps.Clone(control.Teardown)
			damage(&r)
			r.finish(control.FinishedAt)
			if r.Passed || len(r.Failures) == 0 {
				t.Fatal("inconsistent evidence accepted")
			}
		})
	}
}

type partialLeakObserver struct{ Observer }

func (o partialLeakObserver) Leaks(ctx context.Context, ops []string) (Leaks, error) {
	// Drop the newest runtime and mutate the supplied slice. The driver
	// must retain the original list independently for its report.
	ops[len(ops)-1] = ops[0]
	return o.Observer.Leaks(ctx, ops[:len(ops)-1])
}

func TestTeardownRefusesPartialRuntimeScan(t *testing.T) {
	w := newWorld()
	d := driver(w, 3)
	d.Observer = partialLeakObserver{d.Observer}
	report := d.Run(context.Background())
	if report.Passed || report.Teardown["passed"] != false || !failedIDs(report)["teardown.leaks"] {
		t.Fatal("partial leak scan received cleanup credit", report.Failures)
	}
	if !slices.Contains(report.Teardown["operations"].([]string), w.lastRuntime) {
		t.Fatal("lost the requested runtime from the failed report")
	}
}
