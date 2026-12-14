package soak

import "time"

// SteadyCoverage describes the largest interval without a successful,
// nonempty scrape in one run. A long gap alone has no automatic verdict.
type SteadyCoverage struct {
	RunID   string        `json:"run_id"`
	Target  string        `json:"target"`
	Samples int           `json:"successful_samples"`
	From    time.Time     `json:"gap_start"`
	To      time.Time     `json:"gap_end"`
	Longest time.Duration `json:"longest_gap_ns"`
}

func (c *SteadyCoverage) gap(from, to time.Time) {
	if duration := to.Sub(from); duration > c.Longest {
		c.From, c.To, c.Longest = from, to, duration
	}
}

// The sampler waits for a batch to complete before starting the next.
// Within a batch different targets can finish in either order. Check
// each target's recorded order before any cross-run timestamp sorting.
func (info RunInfo) steadyCoverage(samples []Sample) ([]SteadyCoverage, string) {
	type cursor struct {
		last, observed time.Time
		phase          int
		coverage       *SteadyCoverage
	}
	rows := make([]SteadyCoverage, len(info.Targets))
	byName := make(map[string]*cursor, len(rows))
	for i, name := range info.Targets {
		if name == "" || byName[name] != nil {
			return nil, "empty or duplicate scrape target"
		}
		rows[i] = SteadyCoverage{RunID: info.RunID, Target: name}
		byName[name] = &cursor{last: info.Started, observed: info.SteadyStart, coverage: &rows[i]}
	}
	ranks := map[string]int{PhaseBaseline: 1, PhaseSteady: 2, PhaseDrain: 3, PhaseFinal: 4}
	for _, s := range samples {
		c := byName[s.Target]
		if c == nil || ranks[s.Phase] == 0 || (s.OK && s.Error != "") {
			return nil, "invalid scrape target, phase or outcome"
		}
		if s.Time.Before(c.last) || s.Time.After(info.Finished) || ranks[s.Phase] < c.phase {
			return nil, "out-of-order or out-of-run scrape"
		}
		c.last, c.phase = s.Time, ranks[s.Phase]
		if s.Phase == PhaseBaseline && s.Time.After(info.SteadyStart) ||
			s.Phase != PhaseBaseline && s.Time.Before(info.SteadyStart) {
			return nil, "scrape on wrong side of steady start"
		}
		// The phase is read before dispatching a scrape batch. A request
		// can start after drain begins and cannot extend steady coverage.
		if info.duringSteady(s.Phase, s.Time) && s.OK && len(s.Values) > 0 {
			c.coverage.gap(c.observed, s.Time)
			c.observed = s.Time
			c.coverage.Samples++
		}
	}
	for _, c := range byName {
		c.coverage.gap(c.observed, info.DrainStart)
	}
	for _, row := range rows {
		if row.Samples == 0 {
			return rows, "no successful steady sample for " + row.Target
		}
	}
	return rows, ""
}
