package androidacceptance

import (
	"context"
	"encoding/json"
	"maps"
	"math"
	"slices"
	"testing"
	"time"
)

func TestResumeFramesMustBelongToTheirRead(t *testing.T) {
	// One display frame, then two settled frames before input and two after.
	for _, tc := range []struct {
		fault        string
		frame, cycle int
		assertion    string
	}{
		{"stale_resume_frame", 1, 1, "M0-10.display"},
		{"future_resume_frame", 2, 1, "M0-10.app_state"},
		{"stale_resume_frame", 498, 100, "M0-10.app_state"},
		{"stale_resume_frame", 499, 100, "M0-10.input_after_resume"},
		{"future_resume_frame", 500, 100, "M0-10.input_after_resume"},
	} {
		r := run(t, map[string]int{tc.fault: tc.frame}, 100)
		if r.Passed || len(r.Cycles) != tc.cycle || r.Cycles[tc.cycle-1].Passed || !failedIDs(r)[tc.assertion] || r.Teardown["passed"] != true {
			t.Errorf("%s at frame %d: passed=%t attempted=%d failures=%v teardown=%v", tc.fault, tc.frame, r.Passed, len(r.Cycles), r.Failures, r.Teardown["passed"])
		}
	}
}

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
	deleted := slices.IndexFunc(control.Assertions, func(a Assertion) bool { return a.ID == "teardown.deleted" })
	if deleted < 1 || deleted+1 >= len(control.Assertions) || control.Assertions[deleted-1].ID != "teardown.checkpoint_delete" || control.Assertions[deleted+1].ID != "teardown.leaks" {
		t.Fatal("expected source deletion between checkpoint cleanup and leak scan")
	}
	lastInput := slices.IndexFunc(control.Assertions, func(a Assertion) bool {
		return a.Cycle == 100 && a.ID == "M0-10.input_after_resume"
	})
	if lastInput < 1 || control.Assertions[lastInput-1].AtSecond <= 0 {
		t.Fatal("expected final input after app state")
	}
	for name, damage := range map[string]func(*Report){
		"unassigned duplicate input": func(r *Report) {
			a := r.Assertions[lastInput]
			a.Cycle = 0
			r.Assertions = slices.Insert(r.Assertions, lastInput, a)
		},
		"unassigned collection after teardown": func(r *Report) {
			r.Assertions = append(r.Assertions, Assertion{ID: "M0-10.collect", Passed: true, AtSecond: r.FinishedAt.Sub(r.StartedAt).Seconds()})
		},
		"input before app state": func(r *Report) {
			r.Assertions[lastInput].AtSecond = r.Assertions[lastInput-1].AtSecond / 2
		},
		"flattened assertion times": func(r *Report) {
			for i := range r.Assertions {
				r.Assertions[i].AtSecond = 0
			}
		},
		"resume leaves no time for verification": func(r *Report) {
			// Keep all timestamps inside the run even without teardown slack.
			r.FinishedAt = r.FinishedAt.Add(time.Duration(math.Ceil(r.Cycles[99].TotalSeconds)) * time.Second)
			var suspendedAt float64
			for i, a := range r.Assertions {
				if a.Cycle == 100 && a.ID == "M0-10.suspend" {
					suspendedAt = a.AtSecond
				}
				if a.Cycle == 100 && a.ID == "M0-10.resume" {
					for j := i; j < len(r.Assertions); j++ {
						r.Assertions[j].AtSecond = suspendedAt + r.Cycles[99].TotalSeconds
					}
					return
				}
			}
			t.Fatal("missing final resume")
		},
		"negative setup time": func(r *Report) { r.Assertions[0].AtSecond = -1 },
		"missing input time":  func(r *Report) { r.Assertions[lastInput].AtSecond = math.NaN() },
		"leak check after finish": func(r *Report) {
			r.Assertions[deleted+1].AtSecond = r.FinishedAt.Sub(r.StartedAt).Seconds() + 1
		},
		"missing creation scan": func(r *Report) {
			r.Teardown["operations"] = r.Teardown["operations"].([]string)[1:]
		},
		"missing fork scan": func(r *Report) {
			r.Teardown["operations"] = slices.Delete(r.Teardown["operations"].([]string), 1, 2)
		},
		"missing cold restart scan": func(r *Report) {
			r.Teardown["operations"] = slices.Delete(r.Teardown["operations"].([]string), 2, 3)
		},
		"substituted setup scan": func(r *Report) {
			r.Teardown["operations"].([]string)[1] = hexN(0xffff, 32)
		},
		"unobserved extra scan": func(r *Report) {
			r.Teardown["operations"] = append(r.Teardown["operations"].([]string), hexN(0xffff, 32))
		},
		"missing creation identity":     func(r *Report) { delete(r.Identity, "source_create_operation_id") },
		"missing fork identity":         func(r *Report) { delete(r.Identity, "fork_restore_operation_id") },
		"missing cold restart identity": func(r *Report) { delete(r.Identity, "cold_restart_operation_id") },
		"reordered setup identities": func(r *Report) {
			a, b := "source_create_operation_id", "fork_restore_operation_id"
			r.Identity[a], r.Identity[b] = r.Identity[b], r.Identity[a]
		},
		"resume reuses cold restart": func(r *Report) {
			r.Cycles[0].ResumeOperationID = r.Teardown["operations"].([]string)[2]
		},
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
				} else if a.ID == "teardown.leaks" {
					r.Assertions[i].ID = "teardown.checkpoint_delete"
				}
			}
		},
		"missing last cycle":        func(r *Report) { r.Cycles = r.Cycles[:99] },
		"duplicate cycle number":    func(r *Report) { r.Cycles[99].Cycle = 99 },
		"repeated older checkpoint": func(r *Report) { r.Cycles[99].CheckpointID = r.Cycles[0].CheckpointID },
		"failed cycle":              func(r *Report) { r.Cycles[99].Passed = false },
		"contradictory status":      func(r *Report) { r.Cycles[0].Failures = []string{"lost state"} },
		"missing clock sample":      func(r *Report) { r.Cycles[99].ClockSample = nil },
		"missing tolerance":         func(r *Report) { r.ClockToleranceMS = 0 },
		"overflow tolerance":        func(r *Report) { r.ClockToleranceMS = math.MaxInt64 },
		"previous clock from same machine": func(r *Report) {
			r.Cycles[99].ClockSample = r.Cycles[0].ClockSample
			r.Cycles[99].ClockSkewMS = r.Cycles[0].ClockSkewMS
		},
		"clock for fork owner": func(r *Report) { r.Cycles[99].ClockSample.OwnerOperation = r.Identity["fork_restore_operation_id"] },
		"different machine":    func(r *Report) { r.Cycles[99].ClockSample.MachineID = "unrelated" },
		"reversed bracket":     func(r *Report) { r.Cycles[99].ClockSample.HostAfterUnixM = 1 },
		"guest overflow":       func(r *Report) { r.Cycles[99].ClockSample.GuestUnixS = math.MaxInt64/1000 + 1 },
		"outside tolerance with matching skew": func(r *Report) {
			c := &r.Cycles[99]
			c.ClockSample.GuestUnixS += 60
			skew := *c.ClockSkewMS + 60000
			c.ClockSkewMS = &skew
		},
		"inconsistent skew": func(r *Report) { skew := int64(1<<63 - 1); r.Cycles[99].ClockSkewMS = &skew },
		"missing clock":     func(r *Report) { r.Cycles[99].ClockSkewMS = nil },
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
		"collection assertion outside final cycle": func(r *Report) {
			var suspend float64
			for i, a := range r.Assertions {
				if a.Cycle == 100 && a.ID == "M0-10.suspend" {
					suspend = a.AtSecond
				}
				if a.Cycle == 100 && a.ID == "M0-10.collect" {
					delay := suspend + r.Cycles[99].TotalSeconds + 1 - a.AtSecond
					for j := i; j < len(r.Assertions); j++ {
						r.Assertions[j].AtSecond += delay
					}
					r.FinishedAt = r.FinishedAt.Add(time.Duration(math.Ceil(delay)) * time.Second)
					return
				}
			}
			t.Fatal("missing collection assertion")
		},
		"frame after app state": func(r *Report) {
			var suspend float64
			for _, a := range r.Assertions {
				if a.Cycle != 100 {
					continue
				}
				switch a.ID {
				case "M0-10.suspend":
					suspend = a.AtSecond
				case "M0-10.app_state":
					frames := slices.Clone(r.samples["checkpoint_resume_to_frame"])
					frames[99] = a.AtSecond - suspend - r.Cycles[99].DwellSeconds + 1e-6
					r.samples["checkpoint_resume_to_frame"] = frames
					return
				}
			}
			t.Fatal("missing app state assertion")
		},
		"frame before running": func(r *Report) {
			frames := slices.Clone(r.samples["checkpoint_resume_to_frame"])
			frames[99] = r.Cycles[99].ResumeSeconds / 2
			r.samples["checkpoint_resume_to_frame"] = frames
		},
		"missing dwell":           func(r *Report) { r.Cycles[99].DwellSeconds = 0 },
		"dwell longer than cycle": func(r *Report) { r.Cycles[99].DwellSeconds = r.Cycles[99].TotalSeconds },
		"missing total sample": func(r *Report) {
			r.samples["checkpoint_cycle"] = r.samples["checkpoint_cycle"][:99]
		},
		"wrong total": func(r *Report) { r.Cycles[99].TotalSeconds++ },
		"shorter than phases": func(r *Report) {
			r.Cycles[99].TotalSeconds = r.Cycles[99].SuspendSeconds
			v := slices.Clone(r.samples["checkpoint_cycle"])
			v[99] = r.Cycles[99].TotalSeconds
			r.samples["checkpoint_cycle"] = v
		},
		"longer than entire run": func(r *Report) {
			r.Cycles[99].TotalSeconds = r.FinishedAt.Sub(r.StartedAt).Seconds()
			v := slices.Clone(r.samples["checkpoint_cycle"])
			v[99] = r.Cycles[99].TotalSeconds
			r.samples["checkpoint_cycle"] = v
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
		"missing deletion": func(r *Report) {
			r.Assertions = slices.Delete(r.Assertions, deleted, deleted+1)
		},
		"duplicate deletion": func(r *Report) {
			r.Assertions = slices.Insert(r.Assertions, deleted, r.Assertions[deleted])
		},
		"premature deletion": func(r *Report) {
			r.Assertions = slices.Insert(r.Assertions, 0, r.Assertions[deleted])
		},
		"deletion before cleanup": func(r *Report) {
			r.Assertions[deleted-1], r.Assertions[deleted] = r.Assertions[deleted], r.Assertions[deleted-1]
		},
		"deletion after scan": func(r *Report) {
			r.Assertions[deleted+1], r.Assertions[deleted] = r.Assertions[deleted], r.Assertions[deleted+1]
		},
		"missing leak assertion": func(r *Report) {
			r.Assertions = slices.DeleteFunc(r.Assertions, func(a Assertion) bool { return a.ID == "teardown.leaks" })
		},
		"teardown incomplete": func(r *Report) { delete(r.Teardown, "passed") },
	} {
		t.Run(name, func(t *testing.T) {
			r := *control
			r.Cycles = slices.Clone(control.Cycles)
			last := *control.Cycles[99].ClockSample
			r.Cycles[99].ClockSample = &last
			r.Assertions = slices.Clone(control.Assertions)
			r.samples = maps.Clone(control.samples)
			r.Identity = maps.Clone(control.Identity)
			r.Teardown = maps.Clone(control.Teardown)
			r.Teardown["operations"] = slices.Clone(control.Teardown["operations"].([]string))
			damage(&r)
			r.finish(r.FinishedAt)
			if r.Passed || len(r.Failures) == 0 {
				t.Fatal("inconsistent evidence accepted")
			}
		})
	}
}

func TestAlreadyDeletedSourceAssertionOrder(t *testing.T) {
	for _, retained := range []bool{false, true} {
		w := newWorld()
		a := fakeAPI{w}
		f := a.add(hexN(4242, 64))
		d := driver(w, 1)
		d.source, d.sourceAdmission, d.start = f.m, f.m, w.now
		d.r = &Report{Teardown: map[string]any{}}
		api := deletedMachineAPI{}
		want := []string{"teardown.deleted", "teardown.leaks"}
		if retained {
			cp := a.suspend(f)
			d.checkpoint.CheckpointID = cp.ID
			d.checkpoint.ManifestSHA256 = cp.SuspendReceipt.Manifest.SHA256()
			a.cleanup(cp)
			cp.State = "retired"
			api.retired = *cp
			f.m.LifecycleOperationID = cp.CleanupCommand.OperationID
			want = append([]string{"teardown.checkpoint_delete"}, want...)
		}
		f.m.ObservedState, f.m.DesiredState, f.m.RuntimeCurrent = "deleted", "deleted", true
		api.machine = f.m
		d.API = api
		d.teardown(context.Background())
		var got []string
		for _, assertion := range d.r.Assertions {
			got = append(got, assertion.ID)
		}
		if d.r.Teardown["passed"] != true || !slices.Equal(got, want) {
			t.Fatalf("retained=%t: got %v, want %v, failures %v", retained, got, want, d.r.Failures)
		}
	}
}

// Check the public report.json fields against the already finalized run.
// The observer echo and raw timing samples are private to the driver.
func checkSavedTeardown(t *testing.T, r *Report, want []string) {
	t.Helper()
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Passed   *bool
		Identity map[string]string
		Cycles   []struct {
			Cycle             int
			ResumeOperationID string `json:"resume_operation_id"`
		}
		Assertions []Assertion
		Failures   []string
		Teardown   struct {
			Attempted  bool
			Passed     *bool
			Operations []string
		}
	}
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Passed == nil || *saved.Passed != r.Passed || !saved.Teardown.Attempted ||
		saved.Teardown.Passed == nil || *saved.Teardown.Passed != r.Teardown["passed"] {
		t.Fatal("saved report lost the run or teardown verdict")
	}
	if !slices.Equal(saved.Teardown.Operations, want) {
		t.Fatalf("saved teardown operations %v, want %v", saved.Teardown.Operations, want)
	}
	if !maps.Equal(saved.Identity, r.Identity) || len(saved.Cycles) != len(r.Cycles) {
		t.Fatal("saved report lost setup identity or cycles")
	}
	for i, cycle := range saved.Cycles {
		if cycle.Cycle != i+1 || cycle.ResumeOperationID != r.Cycles[i].ResumeOperationID {
			t.Fatalf("saved resume at cycle %d: %+v", i+1, cycle)
		}
	}
	// Preserve the exact order, including final checkpoint retirement and
	// the subsequent leak assertion even when the observer scan failed.
	if !slices.Equal(saved.Assertions, r.Assertions) || !slices.Equal(saved.Failures, r.Failures) {
		t.Fatal("saved report changed ordered assertions or failures")
	}
}

// Even a transient operation seen while the machine is pending must reach
// the final leak scan, without displacing any confirmed runtime.
func TestTeardownScansAdditionalObservedRuntime(t *testing.T) {
	r := run(t, map[string]int{"pending_restart_operation": 1}, 2)
	if !r.Passed {
		t.Fatal(r.Failures)
	}
	want := []string{r.Identity["source_create_operation_id"], r.Identity["fork_restore_operation_id"],
		r.Identity["cold_restart_operation_id"], hexN(0xffff, 32), r.Cycles[0].ResumeOperationID, r.Cycles[1].ResumeOperationID}
	if !slices.Equal(r.scannedOperations, want) || !slices.Equal(r.Teardown["operations"].([]string), want) {
		t.Fatalf("scan %v, teardown %v, want %v", r.scannedOperations, r.Teardown["operations"], want)
	}
	checkSavedTeardown(t, r, want)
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
	checkSavedTeardown(t, report, report.Teardown["operations"].([]string))
}

func TestResumeClockEvidence(t *testing.T) {
	sample := ClockSample{RuntimeOperations: RuntimeOperations{"o", "c"}, Version: 1, Verb: "clock", MachineID: "m", GuestUnixS: 1, HostBeforeUnixM: 1001, HostAfterUnixM: 2001}
	if skew, ok := sample.compare(1); !ok || skew != -501 {
		t.Fatalf("valid interval edge rejected: %d %v", skew, ok)
	}
	sample.HostBeforeUnixM = math.MaxInt64 - 1
	sample.HostAfterUnixM = math.MaxInt64
	sample.GuestUnixS = math.MaxInt64 / 1000
	if skew, ok := sample.compare(1000); !sample.validFor(MachineRef{ID: "m", OperationID: "o", CurrentOperationID: "c"}) || !ok || skew != -806 {
		t.Fatalf("large bracket: %d %v", skew, ok)
	}
	var old Report
	if err := json.Unmarshal([]byte(`{"version":1,"cycles":[{"cycle":1,"clock_skew_ms":-10}]}`), &old); err != nil || old.Cycles[0].ClockSample != nil || *old.Cycles[0].ClockSkewMS != -10 {
		t.Fatalf("legacy clock evidence: %+v %v", old, err)
	}
	report := run(t, nil, 2)
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var saved Report
	if err := json.Unmarshal(raw, &saved); err != nil || !saved.Passed || saved.ClockToleranceMS != 5000 || len(saved.Cycles) != 2 {
		t.Fatalf("saved report: %v %v", err, saved.Failures)
	}
	for _, c := range saved.Cycles {
		if c.ClockSample == nil || !c.ClockSample.validFor(MachineRef{ID: saved.Identity["machine_id"], OperationID: saved.Identity["source_create_operation_id"], CurrentOperationID: c.ResumeOperationID}) || c.ClockSkewMS == nil {
			t.Fatalf("lost clock evidence: %+v", c)
		}
	}
}

// A warm resume intentionally preserves the machine, guest and container.
// Previous observations for that same machine must not count a second time.
type staleResumeObserver struct {
	stale string
	Observer
	driver   *Driver
	ready    Readiness
	exposure Exposure
	clock    ClockSample
}

func (o *staleResumeObserver) Readiness(ctx context.Context, m MachineRef) (Readiness, error) {
	if o.driver.cycle == 100 && o.stale == "ready" {
		return o.ready, nil
	}
	r, err := o.Observer.Readiness(ctx, m)
	if o.driver.cycle == 1 {
		o.ready = r
	}
	return r, err
}

func (o *staleResumeObserver) Exposure(ctx context.Context, m MachineRef) (Exposure, error) {
	if o.driver.cycle == 100 && o.stale == "exposure" {
		return o.exposure, nil
	}
	r, err := o.Observer.Exposure(ctx, m)
	if o.driver.cycle == 1 {
		o.exposure = r
	}
	return r, err
}

func (o *staleResumeObserver) Clock(ctx context.Context, m MachineRef) (ClockSample, error) {
	if o.driver.cycle == 100 && o.stale == "clock" {
		return o.clock, nil
	}
	r, err := o.Observer.Clock(ctx, m)
	if o.driver.cycle == 1 {
		o.clock = r
	}
	return r, err
}

func TestLastCycleRejectsEarlierRuntimeObservations(t *testing.T) {
	for _, tc := range []struct{ field, id string }{
		{"ready", "M0-10.binder_display_ready"},
		{"exposure", "M0-10.adb_loopback_only"},
		{"clock", "M0-10.clock"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			d := driver(newWorld(), 100)
			d.Observer = &staleResumeObserver{Observer: d.Observer, driver: d, stale: tc.field}
			r := d.Run(t.Context())
			if r.Passed || len(r.Cycles) != 100 || r.Cycles[99].Passed || r.Teardown["passed"] != true || len(r.Failures) != 1 || !failedIDs(r)[tc.id] {
				t.Fatalf("passed=%t cycles=%d failures=%v teardown=%v", r.Passed, len(r.Cycles), r.Failures, r.Teardown["passed"])
			}
		})
	}
}

func TestPilotCycleDuration(t *testing.T) {
	d := driver(newWorld(), 2)
	d.Config.SuspendDwell = 7 * time.Second
	r := d.Run(context.Background())
	if !r.Passed {
		t.Fatal(r.Failures)
	}
	var totals []float64
	for _, c := range r.Cycles {
		want := c.SuspendSeconds + 7 + c.ResumeSeconds + c.VerifySeconds + c.CollectSeconds
		if c.DwellSeconds != 7 || math.Abs(c.TotalSeconds-want) > 1e-9 {
			t.Fatalf("cycle %d measured %v, want %v", c.Cycle, c.TotalSeconds, want)
		}
		totals = append(totals, c.TotalSeconds)
	}
	for _, m := range r.Measurements {
		if m.Metric == "checkpoint_cycle" {
			if m.Samples != 2 || !slices.Equal(m.Values, totals) || m.P95 != nil || m.Median != (totals[0]+totals[1])/2 || totals[0] == totals[1] {
				t.Fatalf("unexpected pilot measurement %+v", m)
			}
			return
		}
	}
	t.Fatal("missing pilot measurement")
}

func TestCheckpointProbeStateLiveAndArchived(t *testing.T) {
	check := func(r *Report, want bool) {
		t.Helper()
		raw, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := r.checkCycleEvidence(); (err == nil) != want {
			t.Errorf("live evidence: want accepted=%t, got %v", want, err)
		}
		if ReviewClock(append(raw, '\n'), r.RunID, r.Identity["machine_id"], r.Identity["source_create_operation_id"], r.RequestedCycle, 0, 0) != want {
			t.Errorf("archived evidence: want accepted=%t", want)
		}
	}
	index := func(r *Report, id string, cycle int) int {
		t.Helper()
		for i, a := range r.Assertions {
			if a.ID == id && a.Cycle == cycle {
				return i
			}
		}
		t.Fatalf("missing %s at cycle %d", id, cycle)
		return -1
	}
	control := run(t, nil, 100)
	control.RunID = "android-accept-abcdef123456"
	check(control, true)
	cold := index(control, "M0-10.cold.button_retained", 0)
	state := index(control, "M0-10.app_state", 100)
	input := index(control, "M0-10.input_after_resume", 100)
	t.Run("duplicate baseline", func(t *testing.T) {
		r := *control
		r.Assertions = slices.Insert(slices.Clone(control.Assertions), cold, control.Assertions[cold])
		check(&r, false)
	})
	for name, damage := range map[string]func([]Assertion){
		"missing baseline":           func(a []Assertion) { a[cold].ID = "other" },
		"changed cold button":        func(a []Assertion) { a[cold].Observed = hexN(1, 64) },
		"changed resumed button":     func(a []Assertion) { a[state].Observed = "swipe left button " + hexN(1, 64) },
		"changed button after input": func(a []Assertion) { a[input].Observed = "swipe right button " + hexN(1, 64) },
		"lost prior direction":       func(a []Assertion) { a[state].Observed = a[input].Observed },
		"ignored final swipe":        func(a []Assertion) { a[input].Observed = a[state].Observed },
	} {
		t.Run(name, func(t *testing.T) {
			r := *control
			r.Assertions = slices.Clone(control.Assertions)
			damage(r.Assertions)
			check(&r, false)
		})
	}

	// Even and odd scripts leave different directions for the viewers.
	for name, swipes := range map[string]int{"even graphics": 2, "odd graphics": 3} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			d := driver(w, 2)
			d.Config.M604 = m604Config(w)
			d.Config.M604.GraphicsSwipes = swipes
			r := d.Run(context.Background())
			r.RunID = control.RunID
			check(r, true)
			for _, key := range []string{"graphics_swipes", "concurrent_viewers"} {
				value := r.Identity[key]
				r.Identity[key] = "0" + value
				check(r, false)
				r.Identity[key] = value
			}
			before := index(r, "M6-04.concurrent_same_state", 0)
			after := index(r, "M6-04.concurrent_input_visible", 0)
			for i, other := range map[int]int{before: after, after: before} {
				saved := r.Assertions[i]
				r.Assertions[i].Observed = r.Assertions[other].Observed
				check(r, false)
				r.Assertions[i] = saved
				r.Assertions[i].Scenario = r.Assertions[i+1].Scenario
				check(r, false)
				r.Assertions[i] = saved
			}
			check(r, true)
		})
	}
}

func TestCollectionFollowsVerification(t *testing.T) {
	for _, n := range []int{2, 100} {
		r := run(t, nil, n)
		r.RunID = "android-accept-abcdef123456"
		checkReportEvidence(t, r, true)
		at := func(id string) *float64 {
			t.Helper()
			i := slices.IndexFunc(r.Assertions, func(a Assertion) bool {
				return a.Cycle == n && a.ID == "M0-10."+id
			})
			if i < 0 {
				t.Fatalf("missing %s at cycle %d", id, n)
			}
			return &r.Assertions[i].AtSecond
		}
		c := r.Cycles[n-1]
		earliest := *at("suspend") + c.DwellSeconds + c.ResumeSeconds + c.VerifySeconds
		input, collect := at("input_after_resume"), at("collect")
		// Leave room to move collection earlier without reversing the
		// assertions or changing any phase duration or measurement.
		*input = *at("app_state")
		if *input >= earliest-2e-9 {
			t.Fatalf("expected a measurable input interval at cycle %d", n)
		}
		*collect = earliest
		checkReportEvidence(t, r, true)
		*collect -= 2e-9
		checkReportEvidence(t, r, false)
	}
}
