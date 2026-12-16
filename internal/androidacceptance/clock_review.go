package androidacceptance

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"time"
)

// ReviewClock checks only published cycle evidence against independent pins.
// It cannot replay the observer or certify that the run took place.
func ReviewClock(raw []byte, run, machine, owner string, cycles int, dwell, tolerance time.Duration) bool {
	var r Report
	if json.Unmarshal(raw, &r) != nil {
		return false
	}
	// Require the exact driver encoding, including LF. Reject duplicate keys,
	// aliases, unexpected fields and nulls decoded as scalar defaults.
	encoded, err := json.MarshalIndent(&r, "", "  ")
	if err != nil || !bytes.Equal(raw, append(encoded, '\n')) {
		return false
	}
	if r.Version != 1 || r.Kind != "android-managed-acceptance" || !r.Passed || r.Failures == nil || len(r.Failures) != 0 ||
		!regexp.MustCompile(`^android-accept-[0-9a-f]{12}$`).MatchString(run) || run != r.RunID ||
		!operationID.MatchString(machine) || machine != r.Identity["machine_id"] || owner != r.Identity["source_create_operation_id"] ||
		cycles < 1 || cycles != r.RequestedCycle || cycles != len(r.Cycles) || (cycles >= 100) != slices.Contains(r.TrackerTasks, "M0-10") ||
		r.StartedAt.IsZero() || !r.FinishedAt.After(r.StartedAt) || dwell < 0 || tolerance < 0 {
		return false
	}
	cfg := Config{SuspendDwell: dwell, ClockTolerance: tolerance}
	cfg.defaults()
	if r.ClockToleranceMS != cfg.ClockTolerance.Milliseconds() || r.Teardown["attempted"] != true || r.Teardown["passed"] != true || len(r.Teardown) != 3 {
		return false
	}
	ops, ok := r.Teardown["operations"].([]any)
	if !ok {
		return false
	}
	operations := make([]string, len(ops))
	for i, v := range ops {
		operations[i], _ = v.(string)
	}
	for _, a := range r.Assertions {
		if !a.Passed {
			return false
		}
	}
	var frames []float64
	found := false
	for _, m := range r.Measurements {
		if m.Metric != "checkpoint_resume_to_frame" {
			continue
		}
		if found || m.Samples != cycles || m.Unit != "s" || m.Min <= 0 || m.Max < m.Min {
			return false
		}
		found = true
		if cycles <= 10 {
			if len(m.Values) != cycles {
				return false
			}
			frames = m.Values
		} else if m.Values != nil {
			return false
		}
	}
	return found && r.checkSequence(operations, frames, cfg.SuspendDwell.Seconds()) == nil
}
