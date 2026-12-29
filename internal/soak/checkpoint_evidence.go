package soak

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// The worker owns the machine for the entire suspend/resume and optional
// verification. Other workers may interleave events on different machines.
// Keep only unfinished sequences, in recorder order within this run.
func checkpointCycles(info RunInfo, events []Event, complete func(time.Time)) {
	pending := make(map[int]Event)
	owner := make(map[string]int)
	for _, e := range events {
		last, ok := pending[e.Worker]
		if ok {
			delete(pending, e.Worker)
			delete(owner, last.Machine)
		}
		if w, busy := owner[e.Machine]; busy {
			delete(pending, w)
			delete(owner, e.Machine)
		}
		if e.Worker < 1 || e.Worker > info.Workers || !info.duringSteady(e.Phase, e.Time) ||
			e.Outcome != "success" || e.Error != "" || !validMachineLabel(e.Machine) {
			continue
		}
		follows := ok && last.Machine == e.Machine && !e.Time.Before(last.Time)
		switch {
		case e.Action == "suspend" && e.Step == "" && e.Operation != "":
		case follows && last.Action == "suspend" && e.Action == "resume" && e.Step == "" &&
			e.Operation != "" && e.Operation != last.Operation:
			if !info.StateCanary {
				complete(e.Time)
				continue
			}
		case follows && last.Action == "resume" && e.Action == ActionCanaryVerify && e.Step == "checkpoint_cycle" && e.Operation == "":
			complete(e.Time)
			continue
		default:
			continue
		}
		pending[e.Worker], owner[e.Machine] = e, e.Worker
	}
}

func runCheckpointCheck(info RunInfo, events []Event) Check {
	n := 0
	checkpointCycles(info, events, func(time.Time) { n++ })
	return Check{Name: "run_checkpoint_cycles", Target: info.RunID, Status: statusOf(n > 0),
		Final: float64(n), Limit: "> 0 successful steady suspend/resume cycles with verification when canaries enabled"}
}

// CheckpointCoverage measures recorded completions within a shared window.
// A cycle starts here at the suspend result, not at command submission.
type CheckpointCoverage struct {
	RunID           string        `json:"run_id"`
	Canary          bool          `json:"state_canary"`
	Completions     int           `json:"distinct_completion_times"`
	TimeRegression  bool          `json:"time_regression"`
	ReusedOperation bool          `json:"reused_operation"`
	Longest         time.Duration `json:"longest_gap_ns"`
	From            time.Time     `json:"gap_start"`
	To              time.Time     `json:"gap_end"`
}

func checkpointCoverage(r recordedRun, start, end time.Time) CheckpointCoverage {
	row := CheckpointCoverage{RunID: r.info.RunID, Canary: r.info.StateCanary}
	seen := map[string]bool{}
	workers := map[int]time.Time{}
	machines := map[string]time.Time{}
	for _, e := range r.events {
		// Sort only after checking recorder order across successive cycles.
		if e.Phase == PhaseSteady && e.Worker > 0 && e.Worker <= r.info.Workers {
			if e.Time.Before(workers[e.Worker]) {
				row.TimeRegression = true
			}
			workers[e.Worker] = e.Time
			if validMachineLabel(e.Machine) {
				if e.Time.Before(machines[e.Machine]) {
					row.TimeRegression = true
				}
				machines[e.Machine] = e.Time
			}
		}
		if (e.Action == "suspend" || e.Action == "resume") && e.Operation != "" && e.Outcome == "success" {
			if seen[e.Operation] {
				row.ReusedOperation = true
			}
			seen[e.Operation] = true
		}
	}
	// Narrow the matcher itself so a partial cycle at either boundary
	// cannot receive credit. Keep all events for interruption detection.
	info := r.info
	info.SteadyStart, info.DrainStart = start, end.Add(-time.Nanosecond)
	var times []time.Time
	checkpointCycles(info, r.events, func(t time.Time) { times = append(times, t) })
	slices.SortFunc(times, time.Time.Compare)
	times = slices.CompactFunc(times, time.Time.Equal)
	row.Completions = len(times)
	prior := start
	for _, t := range append(times, end) {
		if gap := t.Sub(prior); gap > row.Longest {
			row.Longest, row.From, row.To = gap, prior, t
		}
		prior = t
	}
	return row
}

// RequireCheckpointCoverage applies an operator-selected completion gap
// independently to each run configured for suspend and resume.
func (r *Report) RequireCheckpointCoverage(gap time.Duration) {
	c := Check{Name: "checkpoint_coverage", Status: "fail", Limit: "distinct checkpoint operations and maximum completion gap " + gap.String()}
	if r.Observation == nil || len(r.Observation.Checkpoints) == 0 || gap <= 0 {
		c.Detail = "missing checkpoint coverage or invalid gap"
		r.Checks = append(r.Checks, c)
		r.Pass = false
		return
	}
	for _, row := range r.Observation.Checkpoints {
		c.Target = row.RunID
		c.Status = statusOf(!row.TimeRegression && !row.ReusedOperation && row.Completions > 0 && row.Longest <= gap)
		c.Final = row.Longest.Seconds()
		c.Detail = fmt.Sprintf("%d distinct completion times, longest gap %s, reused operation %t, time regression %t", row.Completions, row.Longest, row.ReusedOperation, row.TimeRegression)
		r.Checks = append(r.Checks, c)
		r.Pass = r.Pass && c.Status == "pass"
	}
}

func checkpointCoverageMarkdown(b *strings.Builder, rows []CheckpointCoverage) {
	if len(rows) == 0 {
		return
	}
	b.WriteString("\n## Checkpoint completions in the shared window\n\n| Run | Canary | Distinct times | Reused operation | Time regression | Longest gap | From | To |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, row := range rows {
		fmt.Fprintf(b, "| %s | %t | %d | %t | %t | %s | %s | %s |\n", row.RunID, row.Canary, row.Completions, row.ReusedOperation, row.TimeRegression, row.Longest, row.From.Format(time.RFC3339Nano), row.To.Format(time.RFC3339Nano))
	}
}
