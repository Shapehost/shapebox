package soak

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Combined leak checks. N harness processes started together against one
// installation (one tenant each) share their metrics targets, so each run's
// own leak checks see the others' machines. Combine judges the runs as one:
// for every target it compares the last baseline sample taken before any run
// started its steady phase with the last final sample taken after every run
// had drained (each run takes its final samples only after its own drain).

// recordedRun is one run directory loaded for Combine.
type recordedRun struct {
	dir     string
	info    RunInfo
	samples []Sample
	events  []Event
	streams []StreamRecord
	inv     []nodeInventories
}

func loadRun(dir string) (recordedRun, error) {
	r := recordedRun{dir: dir}
	var err error
	if r.info, err = readRunInfo(dir); err != nil {
		return r, fmt.Errorf("%s: %w", dir, err)
	}
	if r.samples, err = ReadSamples(dir, r.info.Records); err != nil {
		return r, fmt.Errorf("%s: samples: %w", dir, err)
	}
	if r.events, err = ReadEvents(dir, r.info.Records); err != nil {
		return r, fmt.Errorf("%s: events: %w", dir, err)
	}
	if r.streams, err = ReadStreams(dir, r.info.Records); err != nil {
		return r, fmt.Errorf("%s: streams: %w", dir, err)
	}
	if r.inv, err = readInventories(dir); err != nil {
		return r, fmt.Errorf("%s: inventory: %w", dir, err)
	}
	return r, nil
}

// combinedWindow is the leak-judgment window across runs: base is the
// earliest steady start; final is the latest moment some run took its first
// final sample, so every run had drained by then.
type combinedWindow struct {
	base, final time.Time
	shared      time.Duration
	problems    []string
}

func windowOf(runs []recordedRun) combinedWindow {
	var w combinedWindow
	var latestStart, earliestDrain time.Time
	for _, r := range runs {
		id := r.info.RunID
		if r.info.SteadyStart.After(latestStart) {
			latestStart = r.info.SteadyStart
		}
		if earliestDrain.IsZero() || r.info.DrainStart.Before(earliestDrain) {
			earliestDrain = r.info.DrainStart
		}
		if r.info.SteadyStart.IsZero() {
			w.problems = append(w.problems, id+": no steady start")
		} else if w.base.IsZero() || r.info.SteadyStart.Before(w.base) {
			w.base = r.info.SteadyStart
		}
		var first time.Time
		for _, s := range r.samples {
			if s.Phase == PhaseFinal && (first.IsZero() || s.Time.Before(first)) {
				first = s.Time
			}
		}
		if first.IsZero() {
			w.problems = append(w.problems, id+": no final sample (run did not finish its drain)")
		} else if first.After(w.final) {
			w.final = first
		}
	}
	// Pairwise overlap with a middle run is insufficient. Every tenant
	// must have been in its steady phase during the same interval.
	w.shared = earliestDrain.Sub(latestStart)
	if w.shared <= 0 {
		w.problems = append(w.problems, "no shared steady time across all runs")
	}
	return w
}

// Compare observations for one target within each phase. A baseline can
// share the steady start timestamp, but two conflicting observations in
// the same phase cannot be ordered by the choice of run directories.
// Process counters do not participate in this comparison.
func conflictingAccounting(samples []Sample) bool {
	project := func(s *Sample) map[string]float64 {
		values := make(map[string]float64)
		for key, value := range s.Values {
			name, _, _ := strings.Cut(key, "{")
			switch name {
			case "shapebox_capacity_reserved_machines", "shapebox_capacity_reserved",
				"shapebox_capacity_allocatable", "shapebox_observability_snapshot_timestamp_seconds",
				"shapebox_storage_holds", "shapebox_storage_holds_disk_mib":
				values[key] = value
			}
		}
		return values
	}
	last := make(map[string]*Sample)
	for i := range samples {
		s := &samples[i]
		if !s.OK {
			continue
		}
		if previous := last[s.Phase]; previous != nil && previous.Time.Equal(s.Time) && !maps.Equal(project(previous), project(s)) {
			return true
		}
		last[s.Phase] = s
	}
	return false
}

// Combine evaluates several run directories as one run. The runs must have
// distinct IDs and equal tolerances.
func Combine(dirs []string) (Report, error) {
	if len(dirs) < 2 {
		return Report{}, errors.New("combine needs at least two run directories")
	}
	var runs []recordedRun
	seen := map[string]bool{}
	for _, d := range dirs {
		r, err := loadRun(d)
		if err != nil {
			return Report{}, err
		}
		if seen[r.info.RunID] {
			return Report{}, fmt.Errorf("run %s given twice", r.info.RunID)
		}
		seen[r.info.RunID] = true
		if !reflect.DeepEqual(r.info.Tolerances, runs0(runs, r).info.Tolerances) {
			return Report{}, fmt.Errorf("run %s has different tolerances; combine runs of one configuration", r.info.RunID)
		}
		runs = append(runs, r)
	}
	sort.SliceStable(runs, func(i, j int) bool { return runs[i].info.Started.Before(runs[j].info.Started) })
	w := windowOf(runs)

	info := RunInfo{RunID: "combined", Tolerances: runs[0].info.Tolerances, SteadyStart: w.base}
	var samples []Sample
	var events []Event
	var streams []StreamRecord
	for _, r := range runs {
		ri := r.info
		if info.Started.IsZero() || ri.Started.Before(info.Started) {
			info.Started = ri.Started
		}
		if ri.Finished.After(info.Finished) {
			info.Finished = ri.Finished
		}
		if ri.DrainStart.After(info.DrainStart) {
			info.DrainStart = ri.DrainStart
		}
		if ri.DrainRemaining > math.MaxInt-info.DrainRemaining {
			return Report{}, errors.New("combined drain_remaining overflows")
		}
		info.DrainRemaining += ri.DrainRemaining
		info.Interrupted = info.Interrupted || ri.Interrupted
		info.PreserveOnFailure = info.PreserveOnFailure || ri.PreserveOnFailure
		info.PreservedFailure = info.PreservedFailure || ri.PreservedFailure
		for _, p := range ri.Preserved {
			info.Preserved = append(info.Preserved, ri.RunID+"/"+p)
		}
		info.StateCanary = info.StateCanary || ri.StateCanary
		// The stream checks apply when any run asked for streams.
		info.Mix.Stream += ri.Mix.Stream
		samples = append(samples, r.samples...)
		events = append(events, r.events...)
		streams = append(streams, r.streams...)
	}
	sort.SliceStable(samples, func(i, j int) bool { return samples[i].Time.Before(samples[j].Time) })
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })

	targets, phases := groupSamples(samples)
	for _, t := range targets {
		if conflictingAccounting(t.all) {
			w.problems = append(w.problems, "conflicting accounting observations for one target and phase at the same time")
			break
		}
	}
	for _, t := range targets {
		// Without a window no sample is evidence; leak_checks then fails.
		t.lastBaseline, t.lastFinal = nil, nil
		if len(w.problems) > 0 {
			continue
		}
		for i := range t.all {
			s := &t.all[i]
			if !s.OK {
				continue
			}
			if s.Phase == PhaseBaseline && !s.Time.After(w.base) {
				t.lastBaseline = s
			}
			if s.Phase == PhaseFinal && !s.Time.Before(w.final) {
				t.lastFinal = s
			}
		}
	}
	rep := evaluate(info, targets, phases, events)
	c := Check{Name: "combined_window", Status: statusOf(len(w.problems) == 0), Limit: "shared steady time; baseline before every steady start; final after every drain"}
	if len(w.problems) == 0 {
		c.Detail = fmt.Sprintf("%d runs; baseline <= %s; final >= %s; shared steady time %s", len(runs), w.base.Format(time.RFC3339), w.final.Format(time.RFC3339), w.shared)
	} else {
		c.Detail = strings.Join(w.problems, "; ")
	}
	rep.Checks = append(rep.Checks, c)
	verified := 0
	for _, r := range runs {
		rep.Runs = append(rep.Runs, r.info.RunID)
		rep.Checks = append(rep.Checks, rep.recordedRunCheck(r.info, r.samples, r.events))
		// Shared metrics need a joint leak check, but another tenant cannot
		// supply a run's required verification or browser session.
		if r.info.Mix.PublicationRestore > 0 {
			rep.Checks = append(rep.Checks, runPublicationCheck(r.info, r.events))
		}
		if r.info.StateCanary {
			rep.Checks = append(rep.Checks, runCanaryCheck(r.info, r.events))
		}
		n := verifiedSessions(r.info, r.streams)
		verified += n
		if r.info.Mix.Stream > 0 {
			rep.Checks = append(rep.Checks, Check{Name: "run_stream_sessions", Target: r.info.RunID, Status: statusOf(n > 0), Final: float64(n), Limit: "> 0 verified sessions when mix.stream > 0"})
		}
	}
	addKernel(&rep, mergeInventories(runs))
	addStorage(&rep, runs)
	addStreamChecks(&rep, info, streams, verified)
	rep.Pass = passOf(rep.Checks)
	return rep, nil
}

// runs0 returns the first loaded run, or r itself when none is loaded yet.
func runs0(runs []recordedRun, r recordedRun) recordedRun {
	if len(runs) == 0 {
		return r
	}
	return runs[0]
}

// mergeInventories keeps, per node, the earliest baseline and the latest
// final inventory any run directory recorded.
func mergeInventories(runs []recordedRun) []nodeInventories {
	byNode := map[string]*nodeInventories{}
	type capture struct {
		node  string
		taken time.Time
	}
	seen := map[capture]*Inventory{}
	for _, r := range runs {
		for _, n := range r.inv {
			m := byNode[n.node]
			if m == nil {
				m = &nodeInventories{node: n.node}
				byNode[n.node] = m
			}
			m.err = errors.Join(m.err, n.err)
			// A tied timestamp must not select different evidence when the
			// operator reverses the order of the run directories.
			for _, inv := range []*Inventory{n.base, n.final} {
				if inv == nil {
					continue
				}
				key := capture{n.node, inv.Taken.UTC()}
				if prior := seen[key]; prior != nil && !reflect.DeepEqual(prior.Objects, inv.Objects) {
					m.err = errors.New("conflicting inventories at the same time")
				}
				seen[key] = inv
			}
			if n.base != nil && (m.base == nil || n.base.Taken.Before(m.base.Taken)) {
				m.base = n.base
			}
			if n.final != nil && (m.final == nil || n.final.Taken.After(m.final.Taken)) {
				m.final = n.final
			}
		}
	}
	out := make([]nodeInventories, 0, len(byNode))
	for _, n := range byNode {
		out = append(out, *n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].node < out[j].node })
	return out
}
