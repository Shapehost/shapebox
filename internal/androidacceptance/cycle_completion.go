package androidacceptance

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

// checkCycleEvidence is the final cross-check on a candidate pass. The
// runtime receipt checks happen at each transition. This accounts for the
// complete sequence, including the last cycle, before issuing the verdict.
func (r *Report) checkCycleEvidence() error {
	n := r.RequestedCycle
	if n < 1 || len(r.Cycles) != n {
		return fmt.Errorf("recorded %d of %d requested cycles", len(r.Cycles), n)
	}
	if r.Teardown["attempted"] != true || r.Teardown["passed"] != true || r.Teardown["retained"] == true {
		return fmt.Errorf("missing completed teardown")
	}
	operations, ok := r.Teardown["operations"].([]string)
	if !ok || !slices.Equal(operations, r.scannedOperations) {
		return fmt.Errorf("teardown operation list differs from observer scan")
	}
	for _, metric := range []string{"checkpoint_cycle", "checkpoint_suspend", "checkpoint_resume", "checkpoint_resume_to_frame", "checkpoint_collect"} {
		want := n
		if metric == "checkpoint_collect" {
			want--
		}
		v := r.samples[metric]
		if len(v) != want {
			return fmt.Errorf("%s has %d samples, expected %d", metric, len(v), want)
		}
		for _, s := range v {
			if s <= 0 || math.IsNaN(s) || math.IsInf(s, 0) {
				return fmt.Errorf("invalid %s duration", metric)
			}
		}
	}

	for i, c := range r.Cycles {
		if c.TotalSeconds != r.samples["checkpoint_cycle"][i] ||
			c.SuspendSeconds != r.samples["checkpoint_suspend"][i] || c.ResumeSeconds != r.samples["checkpoint_resume"][i] ||
			(i > 0 && c.CollectSeconds != r.samples["checkpoint_collect"][i-1]) {
			return fmt.Errorf("inconsistent timing at cycle %d", i+1)
		}
	}
	return r.checkSequence(operations, r.samples["checkpoint_resume_to_frame"], r.minimumDwell)
}

// checkSequence checks the evidence shared by live and archived reports.
func (r *Report) checkSequence(operations []string, frames []float64, minimumDwell float64) error {
	if len(frames) != len(r.Cycles) {
		return fmt.Errorf("expected one frame time per cycle")
	}
	scanPosition := make(map[string]int, len(operations))
	for i, op := range operations {
		if !operationID.MatchString(op) || scanPosition[op] != 0 {
			return fmt.Errorf("invalid or duplicate teardown operation")
		}
		scanPosition[op] = i + 1
	}
	// Polling can observe additional operations. Require the three setup
	// runtimes in order before the first resume, without assuming adjacency.
	previous := 0
	for _, key := range []string{"source_create_operation_id", "fork_restore_operation_id", "cold_restart_operation_id"} {
		position := scanPosition[r.Identity[key]]
		if position <= previous {
			return fmt.Errorf("missing or out-of-order setup operation %s", key)
		}
		previous = position
	}
	steps := []string{"suspend", "resume", "binder_display_ready", "same_incarnation", "adb_loopback_only", "clock", "display", "app_state", "input_after_resume", "collect"}
	// The driver records elapsed time synchronously. Equal timestamps are
	// possible at the clock's resolution. Setup and teardown have no cycle
	// number, but a checkpoint step must never be skipped as setup or teardown.
	duration := r.FinishedAt.Sub(r.StartedAt).Seconds()
	elapsed := 0.0
	for _, a := range r.Assertions {
		if math.IsNaN(a.AtSecond) || a.AtSecond < elapsed || a.AtSecond > duration {
			return fmt.Errorf("invalid assertion time for %s at cycle %d", a.ID, a.Cycle)
		}
		elapsed = a.AtSecond
		if step, ok := strings.CutPrefix(a.ID, "M0-10."); ok && a.Cycle == 0 && slices.Contains(steps, step) {
			return fmt.Errorf("missing cycle number for %s", a.ID)
		}
	}
	finalSteps := []string{"teardown.checkpoint_delete", "teardown.deleted", "teardown.leaks"}
	seen := map[string]bool{}
	cursor := 0
	cycleTime := 0.0
	for i, c := range r.Cycles {
		if c.Cycle != i+1 || c.CheckpointID == "" || seen[c.CheckpointID] || !c.Passed || len(c.Failures) != 0 || c.ClockSkewMS == nil {
			return fmt.Errorf("incomplete or repeated evidence at cycle %d", i+1)
		}
		runtime := MachineRef{ID: r.Identity["machine_id"], OperationID: r.Identity["source_create_operation_id"], CurrentOperationID: c.ResumeOperationID}
		if c.ClockSample == nil || runtime.ID == "" || !c.ClockSample.validFor(runtime) {
			return fmt.Errorf("invalid clock sample at cycle %d", c.Cycle)
		}
		if skew, within := c.ClockSample.compare(r.ClockToleranceMS); !within || skew != *c.ClockSkewMS {
			return fmt.Errorf("inconsistent clock evidence at cycle %d", c.Cycle)
		}
		seen[c.CheckpointID] = true
		// Every warm resume creates a distinct runtime. Each must be
		// included in the operation list echoed by the final leak scan.
		if scanPosition[c.ResumeOperationID] <= previous {
			return fmt.Errorf("missing or out-of-order resume operation at cycle %d", c.Cycle)
		}
		previous = scanPosition[c.ResumeOperationID]
		// All phases are sequential. Resume-to-frame overlaps verification,
		// so it bounds the total separately instead of being added twice.
		// Allow one nanosecond per cycle for conversion to float seconds.
		cycleTime += c.TotalSeconds
		if frames[i] < c.ResumeSeconds {
			return fmt.Errorf("frame before resume at cycle %d", i+1)
		}
		active := max(c.ResumeSeconds+c.VerifySeconds, frames[i])
		if c.DwellSeconds <= 0 || math.IsNaN(c.DwellSeconds) || c.DwellSeconds < minimumDwell ||
			c.SuspendSeconds <= 0 || c.ResumeSeconds <= 0 || c.VerifySeconds <= 0 || math.IsNaN(c.VerifySeconds) ||
			(i == 0 && c.CollectSeconds != 0) || (i > 0 && c.CollectSeconds <= 0) ||
			c.TotalSeconds+1e-9 < c.SuspendSeconds+c.DwellSeconds+active+c.CollectSeconds ||
			cycleTime > duration+float64(i+1)*1e-9 {
			return fmt.Errorf("inconsistent total duration at cycle %d", i+1)
		}
		var suspendedAt float64
		for _, step := range steps {
			if step == "collect" && i == 0 {
				continue
			}
			for cursor < len(r.Assertions) && r.Assertions[cursor].Cycle == 0 {
				if slices.Contains(finalSteps, r.Assertions[cursor].ID) {
					return fmt.Errorf("premature teardown assertion at cycle %d", c.Cycle)
				}
				cursor++
			}
			if cursor == len(r.Assertions) || r.Assertions[cursor].Cycle != c.Cycle || r.Assertions[cursor].ID != "M0-10."+step {
				return fmt.Errorf("expected %s at cycle %d", step, c.Cycle)
			}
			a := r.Assertions[cursor]
			switch step {
			case "suspend":
				suspendedAt = a.AtSecond
			case "resume":
				// The assertions enclose the entire measured sleep, but the
				// resume assertion precedes the end of the resume timer.
				// Verification and collection both follow the assertion.
				gap := a.AtSecond - suspendedAt
				if gap <= 0 || gap+1e-9 < c.DwellSeconds || gap+c.VerifySeconds+c.CollectSeconds > c.TotalSeconds+1e-9 {
					return fmt.Errorf("inconsistent suspend-to-resume interval at cycle %d", c.Cycle)
				}
			case "app_state":
				if a.AtSecond-suspendedAt+1e-9 < c.DwellSeconds+frames[i] {
					return fmt.Errorf("frame after app state assertion at cycle %d", c.Cycle)
				}
			case "input_after_resume", "collect":
				if a.AtSecond-suspendedAt > c.TotalSeconds+1e-9 {
					return fmt.Errorf("%s outside cycle %d", step, c.Cycle)
				}
			case "clock":
				if !a.Passed || a.Expected != fmt.Sprintf("guest realtime within %dms of host after resume", r.ClockToleranceMS) ||
					a.Observed != fmt.Sprintf("skew %dms", *c.ClockSkewMS) {
					return fmt.Errorf("inconsistent clock assertion at cycle %d", c.Cycle)
				}
			}
			cursor++
		}
	}
	next := 0
	for _, a := range r.Assertions[cursor:] {
		if a.Cycle != 0 {
			return fmt.Errorf("unexpected extra assertion at cycle %d", a.Cycle)
		}
		if !slices.Contains(finalSteps, a.ID) {
			continue
		}
		if next == len(finalSteps) || a.ID != finalSteps[next] || !a.Passed {
			return fmt.Errorf("invalid or out-of-order %s assertion", a.ID)
		}
		next++
	}
	if next != len(finalSteps) {
		return fmt.Errorf("missing %s assertion", finalSteps[next])
	}
	return nil
}
