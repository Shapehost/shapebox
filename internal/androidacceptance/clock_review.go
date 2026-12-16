package androidacceptance

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strings"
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
	frames, ok := r.reviewMeasurements()
	return ok && r.checkSequence(operations, frames, cfg.SuspendDwell.Seconds()) == nil
}

func (r *Report) reviewMeasurements() ([]float64, bool) {
	measurements := map[string]Measurement{}
	for _, m := range r.Measurements {
		if !strings.HasPrefix(m.Metric, "checkpoint_") {
			continue
		}
		if _, exists := measurements[m.Metric]; exists {
			return nil, false
		}
		measurements[m.Metric] = m
	}
	series := map[string][]float64{}
	var lower, upper []float64
	for i, c := range r.Cycles {
		series["checkpoint_cycle"] = append(series["checkpoint_cycle"], c.TotalSeconds)
		series["checkpoint_suspend"] = append(series["checkpoint_suspend"], c.SuspendSeconds)
		series["checkpoint_resume"] = append(series["checkpoint_resume"], c.ResumeSeconds)
		if i > 0 {
			series["checkpoint_collect"] = append(series["checkpoint_collect"], c.CollectSeconds)
		}
		lower = append(lower, c.ResumeSeconds)
		upper = append(upper, c.TotalSeconds+1e-9-c.SuspendSeconds-c.DwellSeconds-c.CollectSeconds)
	}
	for name, values := range series {
		if !reflect.DeepEqual(measurements[name], summarize(name, values)) {
			return nil, false
		}
		delete(measurements, name)
	}
	const frame = "checkpoint_resume_to_frame"
	m, ok := measurements[frame]
	if !ok || len(measurements) != 1 || m.Samples != len(r.Cycles) {
		return nil, false
	}
	if m.Samples <= 10 {
		return m.Values, len(m.Values) == m.Samples && reflect.DeepEqual(m, summarize(frame, m.Values))
	}
	// Long runs omit individual frame values. Since each frame is bounded
	// between resume and the available time, sorting preserves those bounds
	// at every rank. The actual frame-to-cycle pairing cannot be recovered.
	lo, hi := summarize(frame, lower), summarize(frame, upper)
	if m.Values != nil || m.Unit != lo.Unit || m.Conditions != lo.Conditions ||
		m.Min < lo.Min || m.Min > hi.Min || m.Max < lo.Max || m.Max > hi.Max ||
		m.Median < m.Min || m.Median > m.Max || m.Median < lo.Median || m.Median > hi.Median {
		return nil, false
	}
	if lo.P95 == nil {
		return nil, m.P95 == nil
	}
	return nil, m.P95 != nil && *m.P95 >= m.Median && *m.P95 <= m.Max && *m.P95 >= *lo.P95 && *m.P95 <= *hi.P95
}
