package soak

import (
	"math"
	"sort"
	"time"
)

// ClientWindow records a half-open interval on one runner's monotonic clock.
// The origin is steady start. Each runner has its own independent timeline.
type ClientWindow struct {
	Start int64 `json:"start_ns"`
	End   int64 `json:"end_ns"`
}

type SnapshotWaits struct {
	MaxLocalClockDifference time.Duration `json:"max_local_clock_difference_ns"`
	RunID                   string        `json:"run_id"`
	Waits                   int           `json:"successful_waits"`
	Peak                    int           `json:"peak_waits"`
	DuringPressure          int           `json:"peak_waits_during_pressure"`
	Overlap                 time.Duration `json:"overlap_ns"`
	OverlapDuringPressure   time.Duration `json:"overlap_during_pressure_ns"`
	Status                  string        `json:"status"`
}

// Only successful waits and successful pressure commands can contribute.
// Never credit shared machines, repeated operations or double-booked workers.
func snapshotWaits(info RunInfo, events []Event) SnapshotWaits {
	return snapshotWaitsBetween(info, events, 0, info.DrainStart.Sub(info.SteadyStart).Nanoseconds())
}

// Intersect the runner's monotonic intervals with [from, to), expressed
// as offsets from its steady start. Validate ownership even outside that
// window so clipping cannot repair contradictory evidence.
func snapshotWaitsBetween(info RunInfo, events []Event, from, to int64) SnapshotWaits {
	return timedWorkload(info, events, from, to, nil)
}

// Check the same worker, slot and machine claims for both kinds of
// evidence. Pressure-only workloads do not require a snapshot operation.
func timedWorkload(info RunInfo, events []Event, from, to int64, pressure *PressureCoverage) SnapshotWaits {
	// At a shared boundary release the previous claim before reusing it.
	const (
		release = iota
		claim
		beginWait
	)
	type edge struct {
		at   int64
		kind int
		e    *Event
	}
	var edges []edge
	missing := SnapshotWaits{RunID: info.RunID, Status: "unavailable"}
	invalid := SnapshotWaits{RunID: info.RunID, Status: "inconsistent"}
	out := SnapshotWaits{RunID: info.RunID, Status: "measured"}
	ops := map[string]bool{}
	for i := range events {
		e := &events[i]
		if (e.Action != "snapshot_create" && e.Action != "storage_pressure") || e.Outcome != "success" || !info.duringSteady(e.Phase, e.Time) {
			continue
		}
		w := e.ClientWindow
		if w == nil {
			return missing
		}
		if e.Error != "" || e.Step != "" || !validMachineLabel(e.Machine) || e.Worker < 1 || e.Worker > info.Workers ||
			w.Start < 0 || w.End <= w.Start || w.End > info.DrainStart.Sub(info.SteadyStart).Nanoseconds() ||
			math.IsNaN(e.Seconds) || math.IsInf(e.Seconds, 0) || time.Duration(w.End-w.Start).Seconds() > e.Seconds {
			return invalid
		}
		if e.Action == "snapshot_create" {
			if !publicationHexID.MatchString(e.Operation) || ops[e.Operation] {
				return invalid
			}
			ops[e.Operation] = true
			if w.Start < to && w.End > from {
				out.Waits++
			}
		} else if e.Operation != "" || info.Mix.StoragePressure <= 0 || time.Duration(w.End-w.Start).Seconds() != e.Seconds {
			return invalid
		}
		// Compare elapsed wall and monotonic time from this runner's
		// steady start before clipping. A constant host offset cancels.
		delta := e.Time.UTC().Sub(info.SteadyStart.UTC()) - time.Duration(w.End)
		out.MaxLocalClockDifference = max(out.MaxLocalClockDifference, delta.Abs())
		if pressure != nil && e.Action == "storage_pressure" {
			pressure.MaxLocalClockDifference = max(pressure.MaxLocalClockDifference, delta.Abs())
		}
		// The runner owns the worker and machine throughout admission.
		// Find the shortest possible recorded duration without rounding
		// floating-point seconds back into an earlier claim.
		lo, hi := w.End-w.Start, w.End
		for lo < hi {
			mid := lo + (hi-lo)/2
			if time.Duration(mid).Seconds() < e.Seconds {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		if time.Duration(lo).Seconds() != e.Seconds {
			return invalid
		}
		edges = append(edges, edge{w.End - lo, claim, e}, edge{w.End, release, e})
		if e.Action == "snapshot_create" {
			edges = append(edges, edge{w.Start, beginWait, e})
		}
	}
	if len(ops) == 0 && pressure == nil {
		return missing
	}
	sort.Slice(edges, func(i, j int) bool {
		a, b := edges[i], edges[j]
		if a.at == b.at {
			return a.kind < b.kind
		}
		return a.at < b.at
	})
	machines, workers := map[string]bool{}, map[int]bool{}
	waits, captures := 0, 0
	previous := from
	var last int64
	for _, v := range edges {
		// The active set describes the half-open span before this edge.
		// Count elapsed time once, regardless of how many pairs overlap.
		if elapsed := min(v.at, to) - max(last, from); elapsed > 0 {
			pressure := len(workers) > captures
			out.Peak = max(out.Peak, waits)
			if pressure {
				out.DuringPressure = max(out.DuringPressure, waits)
			}
			if waits >= 2 {
				out.Overlap += time.Duration(elapsed)
				if pressure {
					out.OverlapDuringPressure += time.Duration(elapsed)
				}
			}
		}
		last = v.at
		e := v.e
		switch v.kind {
		case beginWait:
			waits++
			continue
		case release:
			delete(machines, e.Machine)
			delete(workers, e.Worker)
			if e.Action == "snapshot_create" {
				waits--
				captures--
			} else if pressure != nil && v.at >= from && v.at < to {
				if pressure.Completions == 0 || v.at != previous {
					pressure.Completions++
					pressure.gap(info.SteadyStart, previous, v.at)
					previous = v.at
				}
			}
			continue
		}
		if machines[e.Machine] || workers[e.Worker] {
			return invalid
		}
		machines[e.Machine], workers[e.Worker] = true, true
		if e.Action == "snapshot_create" {
			captures++
		}
		// Restore reserves a fork before claiming its source. Mixed runs
		// record the same snapshot_create action for both kinds of wait.
		slots := len(machines)
		if info.Mix.Snapshot == 0 && info.Mix.SnapshotRestore > 0 {
			slots += captures
		}
		if slots > info.MaxMachines {
			return invalid
		}
	}
	if pressure != nil {
		pressure.gap(info.SteadyStart, previous, to)
		pressure.Status = "measured"
		if len(ops) == 0 {
			return missing
		}
	}
	return out
}
