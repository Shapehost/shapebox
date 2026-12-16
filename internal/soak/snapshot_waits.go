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
	RunID          string `json:"run_id"`
	Waits          int    `json:"successful_waits"`
	Peak           int    `json:"peak_waits"`
	DuringPressure int    `json:"peak_waits_during_pressure"`
	Status         string `json:"status"`
}

// Only successful waits and successful pressure commands can contribute.
// Never credit shared machines, repeated operations or double-booked workers.
func snapshotWaits(info RunInfo, events []Event) SnapshotWaits {
	type edge struct {
		at    int64
		start bool
		e     *Event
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
			out.Waits++
		} else if e.Operation != "" || info.Mix.StoragePressure <= 0 || time.Duration(w.End-w.Start).Seconds() != e.Seconds {
			return invalid
		}
		edges = append(edges, edge{w.Start, true, e}, edge{w.End, false, e})
	}
	if out.Waits == 0 {
		return missing
	}
	sort.Slice(edges, func(i, j int) bool {
		a, b := edges[i], edges[j]
		if a.at == b.at {
			return !a.start && b.start
		}
		return a.at < b.at
	})
	machines, workers := map[string]bool{}, map[int]bool{}
	waits := 0
	for _, v := range edges {
		e := v.e
		if !v.start {
			delete(machines, e.Machine)
			delete(workers, e.Worker)
			if e.Action == "snapshot_create" {
				waits--
			}
			continue
		}
		if machines[e.Machine] || workers[e.Worker] {
			return invalid
		}
		machines[e.Machine], workers[e.Worker] = true, true
		if e.Action == "snapshot_create" {
			waits++
		}
		// Restore reserves a fork before claiming its source. Mixed runs
		// record the same snapshot_create action for both kinds of wait.
		slots := len(machines)
		if info.Mix.Snapshot == 0 && info.Mix.SnapshotRestore > 0 {
			slots += waits
		}
		if slots > info.MaxMachines {
			return invalid
		}
		out.Peak = max(out.Peak, waits)
		if len(workers) > waits {
			out.DuringPressure = max(out.DuringPressure, waits)
		}
	}
	return out
}
