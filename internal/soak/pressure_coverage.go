package soak

import (
	"fmt"
	"time"
)

// PressureCoverage measures successful guest command completions on the
// runner's monotonic timeline. It does not measure storage utilization.
type PressureCoverage struct {
	MaxLocalClockDifference time.Duration `json:"max_local_clock_difference_ns"`
	RunID                   string        `json:"run_id"`
	Status                  string        `json:"status"`
	SizeChecked             bool          `json:"pressure_size_check"`
	Completions             int           `json:"distinct_completions"`
	Longest                 time.Duration `json:"longest_gap_ns"`
	From                    time.Time     `json:"gap_start"`
	To                      time.Time     `json:"gap_end"`
}

func (p *PressureCoverage) gap(origin time.Time, from, to int64) {
	if d := time.Duration(to - from); d > p.Longest {
		p.Longest = d
		p.From = origin.Add(time.Duration(from))
		p.To = origin.Add(time.Duration(to))
	}
}

// RequirePressureCoverage applies an operator-selected completion gap to
// every runner configured for pressure in the shared workload interval.
func (r *Report) RequirePressureCoverage(gap time.Duration) {
	c := Check{Name: "pressure_coverage", Status: "fail", Limit: "successful pressure commands with maximum gap " + gap.String()}
	if r.Observation == nil || len(r.Observation.Pressure) == 0 || gap <= 0 {
		c.Detail = "missing pressure workload or invalid gap"
		r.Checks = append(r.Checks, c)
		r.Pass = false
		return
	}
	for _, p := range r.Observation.Pressure {
		c.Target = p.RunID
		c.Status = statusOf(p.Status == "measured" && p.Completions > 0 && p.Longest <= gap)
		c.Final = p.Longest.Seconds()
		c.Detail = fmt.Sprintf("%s, %d distinct completions, longest gap %s, built-in size check %t, maximum local clock difference %s", p.Status, p.Completions, p.Longest, p.SizeChecked, p.MaxLocalClockDifference)
		r.Checks = append(r.Checks, c)
		r.Pass = r.Pass && c.Status == "pass"
	}
}
