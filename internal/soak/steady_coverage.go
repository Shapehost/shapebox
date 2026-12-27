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

// Check each run in recorded order before any cross-run timestamp sorting.
func (info RunInfo) steadyCoverage(samples []Sample) ([]SteadyCoverage, string) {
	return info.coverageBetween(samples, info.SteadyStart, info.DrainStart, false)
}

func (info RunInfo) coverageBetween(samples []Sample, start, end time.Time, distinct bool) ([]SteadyCoverage, string) {
	type cursor struct {
		last, observed time.Time
		batch          int
		coverage       *SteadyCoverage
	}
	rows := make([]SteadyCoverage, len(info.Targets))
	byName := make(map[string]*cursor, len(rows))
	for i, name := range info.Targets {
		if name == "" || byName[name] != nil {
			return nil, "empty or duplicate scrape target"
		}
		rows[i] = SteadyCoverage{RunID: info.RunID, Target: name}
		byName[name] = &cursor{last: info.Started, observed: start, coverage: &rows[i]}
	}
	ranks := map[string]int{PhaseBaseline: 1, PhaseSteady: 2, PhaseDrain: 3, PhaseFinal: 4}
	// scrapeAll chooses one phase for the whole batch and waits for every
	// write. Each batch contains one request per target. The last sampler
	// batch may be partial on cancellation. It can even have read PhaseFinal
	// before cancellation, so count the explicit final batch from the end.
	phase, batch, count := 0, 0, 0
	previousEnd, latest := info.Started, info.Started
	for i, s := range samples {
		c := byName[s.Target]
		rank := ranks[s.Phase]
		// Scrape publishes measurements only after successful parsing.
		// A failure must explain the gap and carry no partial readings.
		if c == nil || rank == 0 || (s.OK && s.Error != "") ||
			(!s.OK && (s.Error == "" || len(s.Values) != 0)) {
			return nil, "invalid scrape target, phase or outcome"
		}
		if rank < phase {
			return nil, "out-of-order scrape phase"
		}
		if rank > phase || count == len(rows) || (s.Phase == PhaseFinal && len(samples)-i == len(rows)) {
			if phase != 0 && rank > phase && s.Phase != PhaseFinal && count != len(rows) {
				return nil, "incomplete scrape batch before sampler shutdown"
			}
			phase, previousEnd = rank, latest
			batch++
			count = 0
		}
		if c.batch == batch {
			return nil, "duplicate target in scrape batch"
		}
		c.batch = batch
		count++
		if s.Time.Before(previousEnd) || s.Time.Before(c.last) || s.Time.After(info.Finished) {
			return nil, "out-of-order or out-of-run scrape"
		}
		if s.Time.After(latest) {
			latest = s.Time
		}
		c.last = s.Time
		if s.Phase == PhaseBaseline && s.Time.After(info.SteadyStart) ||
			s.Phase != PhaseBaseline && s.Time.Before(info.SteadyStart) {
			return nil, "scrape on wrong side of steady start"
		}
		// Use this tenant's drain boundary even when checking only the
		// shared portion of several runs.
		if (s.Phase == PhaseDrain || s.Phase == PhaseFinal) && s.Time.Before(info.DrainStart) {
			return nil, "cleanup scrape before drain"
		}
		// The phase is read before dispatching a scrape batch. A request
		// can start after drain begins and cannot extend steady coverage.
		if s.Phase == PhaseSteady && !s.Time.Before(start) && !s.Time.After(end) && s.OK && len(s.Values) > 0 {
			if distinct && c.coverage.Samples > 0 && s.Time.Equal(c.observed) {
				continue
			}
			c.coverage.gap(c.observed, s.Time)
			c.observed = s.Time
			c.coverage.Samples++
		}
	}
	// The explicit post-join scrape uses the uncancelled cleanup context.
	// A partial sampler batch cannot replace its full set of final records.
	if phase == ranks[PhaseFinal] && count != len(rows) {
		return nil, "incomplete final scrape batch"
	}
	for _, c := range byName {
		c.coverage.gap(c.observed, end)
	}
	for _, row := range rows {
		if row.Samples == 0 {
			return rows, "no successful steady sample for " + row.Target
		}
	}
	return rows, ""
}

// ObservationWindow intersects the workload scheduling intervals. Waiting
// for a last in-flight action can delay DrainStart past the workload timer.
type ObservationWindow struct {
	Pressure      []PressureCoverage   `json:"pressure,omitempty"`
	Start         time.Time            `json:"start"`
	End           time.Time            `json:"end"`
	Shared        time.Duration        `json:"shared_ns"`
	Longest       time.Duration        `json:"longest_gap_ns"`
	MaxGap        time.Duration        `json:"required_max_gap_ns,omitempty"`
	Targets       []SteadyCoverage     `json:"targets"`
	Checkpoints   []CheckpointCoverage `json:"checkpoints,omitempty"`
	Browser       []BrowserCoverage    `json:"browser,omitempty"`
	SnapshotWaits []SnapshotWaits      `json:"snapshot_waits,omitempty"`
}

func observationWindow(runs []recordedRun) *ObservationWindow {
	o := &ObservationWindow{}
	for i, r := range runs {
		info := r.info
		if info.Interrupted || info.SteadyStart.IsZero() || info.Duration.Duration <= 0 ||
			!info.DrainStart.After(info.SteadyStart) || len(info.Targets) == 0 {
			return nil
		}
		end := info.SteadyStart.Add(info.Duration.Duration)
		if end.After(info.DrainStart) {
			end = info.DrainStart
		}
		if i == 0 || info.SteadyStart.After(o.Start) {
			o.Start = info.SteadyStart
		}
		if i == 0 || end.Before(o.End) {
			o.End = end
		}
	}
	o.Shared = o.End.Sub(o.Start)
	if o.Shared <= 0 {
		return nil
	}
	for _, r := range runs {
		rows, _ := r.info.coverageBetween(r.samples, o.Start, o.End, true)
		if rows == nil { // malformed records, distinct from a target with zero observations
			return nil
		}
		for _, row := range rows {
			o.Longest = max(o.Longest, row.Longest)
		}
		o.Targets = append(o.Targets, rows...)
		o.Browser = append(o.Browser, browserCoverage(r, o.Start, o.End)...)
		if r.info.Mix.CheckpointCycle > 0 {
			o.Checkpoints = append(o.Checkpoints, checkpointCoverage(r, o.Start, o.End))
		}
		snapshots := r.info.Mix.Snapshot > 0 || r.info.Mix.SnapshotRestore > 0
		if snapshots || r.info.Mix.StoragePressure > 0 {
			from := o.Start.Sub(r.info.SteadyStart).Nanoseconds()
			to := o.End.Sub(r.info.SteadyStart).Nanoseconds()
			var pressure *PressureCoverage
			if r.info.Mix.StoragePressure > 0 {
				pressure = &PressureCoverage{RunID: r.info.RunID, SizeChecked: r.info.PressureSizeCheck}
			}
			waits := timedWorkload(r.info, r.events, from, to, pressure)
			if pressure != nil {
				if pressure.Status == "" {
					*pressure = PressureCoverage{RunID: r.info.RunID, SizeChecked: r.info.PressureSizeCheck, Status: waits.Status}
				}
				o.Pressure = append(o.Pressure, *pressure)
			}
			if snapshots {
				o.SnapshotWaits = append(o.SnapshotWaits, waits)
			}
		}
	}
	return o
}

// Require72HourCoverage adds the operator's observation gate only on explicit
// replay. A passing pilot remains useful without claiming multi-day evidence.
func (r *Report) Require72HourCoverage(maxGap time.Duration) {
	c := Check{Name: "observation_72h", Status: "fail", Limit: "shared workload >= 72h and every scrape gap <= " + maxGap.String()}
	switch o := r.Observation; {
	case o == nil:
		c.Detail = "missing or invalid shared observation window"
	case maxGap <= 0 || maxGap >= 72*time.Hour:
		c.Detail = "invalid maximum gap"
	default:
		o.MaxGap = maxGap
		c.Detail = "shared " + o.Shared.String() + ", longest gap " + o.Longest.String()
		if o.Shared >= 72*time.Hour && o.Longest <= maxGap && len(o.Targets) > 0 {
			c.Status = "pass"
			for _, row := range o.Targets {
				if row.Samples < 2 {
					c.Status = "fail"
					c.Detail += ", fewer than two observations for " + row.RunID + "/" + row.Target
					break
				}
			}
		}
	}
	r.Checks = append(r.Checks, c)
	r.Pass = r.Pass && c.Status == "pass"
}
