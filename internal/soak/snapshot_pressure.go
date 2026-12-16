package soak

import "fmt"

// RequireSnapshotPressureOverlap applies only to explicit replay. A positive
// result describes overlapping client waits, never simultaneous disk copies.
func (r *Report) RequireSnapshotPressureOverlap() {
	const name = "run_snapshot_pressure_overlap"
	const limit = "two successful snapshot waits during a successful pressure command in the shared window"
	add := func(c Check) {
		c.Name, c.Limit = name, limit
		r.Checks = append(r.Checks, c)
		r.Pass = r.Pass && c.Status == "pass"
	}

	// addWorkloadChecks emits a full row for each enabled runner, even if
	// it attempted no captures. A peer cannot supply its missing evidence.
	expected := make(map[string]bool)
	for _, w := range r.SnapshotWaits {
		if w.RunID == "" || expected[w.RunID] {
			add(Check{Status: "fail", Detail: "missing or duplicate snapshot runner identity"})
			return
		}
		expected[w.RunID] = true
	}
	if len(expected) == 0 {
		add(Check{Status: "fail", Detail: "no snapshot workload configured"})
		return
	}
	shared := make(map[string]SnapshotWaits)
	o := r.Observation
	if o != nil {
		for _, w := range o.SnapshotWaits {
			if _, duplicate := shared[w.RunID]; duplicate || !expected[w.RunID] {
				add(Check{Status: "fail", Detail: "duplicate or unexpected shared snapshot runner"})
				return
			}
			shared[w.RunID] = w
		}
	}
	for _, full := range r.SnapshotWaits {
		c := Check{Target: full.RunID, Status: "fail"}
		w, ok := shared[full.RunID]
		switch {
		case o == nil || o.Shared <= 0 || o.End.Sub(o.Start) != o.Shared:
			c.Detail = "missing or invalid shared observation window"
		case !ok:
			c.Detail = "missing shared snapshot timing"
		case full.Status != "measured" || w.Status != "measured":
			c.Detail = "unavailable or inconsistent client timing"
		case w.Waits < 2 || w.DuringPressure < 2 || w.OverlapDuringPressure <= 0:
			c.Detail = "no positive shared snapshot wait overlap during pressure"
		case full.DuringPressure > full.Peak || full.Peak > full.Waits || full.OverlapDuringPressure > full.Overlap ||
			w.DuringPressure > w.Peak || w.Peak > w.Waits || w.OverlapDuringPressure > w.Overlap ||
			w.Overlap > o.Shared || w.Waits > full.Waits || w.Peak > full.Peak ||
			w.DuringPressure > full.DuringPressure || w.Overlap > full.Overlap ||
			w.OverlapDuringPressure > full.OverlapDuringPressure:
			c.Detail = "inconsistent shared snapshot timing"
		default:
			c.Status = "pass"
			c.Detail = fmt.Sprintf("peak %d client waits during pressure, overlap %s", w.DuringPressure, w.OverlapDuringPressure)
		}
		add(c)
	}
}
