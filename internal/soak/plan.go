package soak

import (
	"errors"
	"math"
	"time"

	"github.com/shapehost/shapebox/internal/streamdriver"
)

// SchedulePlan estimates scheduling opportunities for equal-duration runners.
// No observed command counts, service times or node placements are inferred.
type SchedulePlan struct {
	Shared           Duration         `json:"nominal_shared_window"`
	Shared72         bool             `json:"nominal_shared_at_least_72h"`
	PhaseBudget      Duration         `json:"phase_time_allowance"`
	Picks            int64            `json:"nominal_lifecycle_picks"`
	SessionPicks     int64            `json:"nominal_session_picks"`
	InboxLimit       int              `json:"node_command_limit"`
	InboxScenario    int64            `json:"one_command_per_pick_plus_drain"`
	SnapshotAttempts int64            `json:"nominal_capture_ceiling"`
	OverlapPossible  bool             `json:"workers_and_slots_for_two_waits_with_pressure"`
	StreamSessions   map[string]int64 `json:"stream_sessions_by_row_budget,omitempty"`
}

// Plan expects a validated configuration, including its default timers.
func (c Config) Plan(spread time.Duration) (SchedulePlan, error) {
	var p SchedulePlan
	duration, think := c.Duration.Duration, c.ThinkTime.Duration
	if spread < 0 || duration <= 0 || think <= 0 || c.Workers < 1 || c.SessionWorkers < 0 {
		return p, errors.New("invalid planning interval or workers")
	}
	p.Shared.Duration = max(0, duration-spread)
	p.Shared72 = p.Shared.Duration >= 72*time.Hour
	// Two baseline scrapes separated by one sleep. At steady expiry,
	// lifecycle and session workers finish concurrently before drain.
	tail := c.ActionTimeout.Duration
	if c.SessionWorkers > 0 {
		tail = max(tail, c.ExecTimeout.Duration+time.Minute)
	}
	for _, d := range []time.Duration{c.SampleInterval.Duration, spread, duration, tail, c.DrainTimeout.Duration, c.Settle.Duration} {
		if d < 0 || d > math.MaxInt64-p.PhaseBudget.Duration {
			return p, errors.New("phase allowance exceeds duration range")
		}
		p.PhaseBudget.Duration += d
	}
	// Workers can pick immediately. Use integer ceiling without adding
	// think to duration, and exclude a pick at the deadline.
	perWorker := int64(1 + (duration-1)/think)
	if perWorker > (math.MaxInt64-int64(c.MaxMachines))/int64(max(c.Workers, c.SessionWorkers)) {
		return p, errors.New("nominal picks exceed count range")
	}
	p.Picks = perWorker * int64(c.Workers)
	p.SessionPicks = perWorker * int64(c.SessionWorkers)
	p.InboxLimit = 1024 // nodeclient.ReceiveCommand and prepareCheckpointResume
	p.InboxScenario = p.Picks + int64(c.MaxMachines)
	if c.Mix.Snapshot > 0 || c.Mix.SnapshotRestore > 0 {
		p.SnapshotAttempts = p.Picks
		if c.SnapshotBudget > 0 {
			p.SnapshotAttempts = min(p.SnapshotAttempts, int64(c.SnapshotBudget))
		}
		slots := 3
		if c.Mix.Snapshot == 0 {
			slots += 2 // two restore reservations in addition to the three sources
		}
		p.OverlapPossible = c.Mix.StoragePressure > 0 && c.Workers >= 3 && c.MaxMachines >= slots && p.SnapshotAttempts >= 2
	}
	if c.Mix.Stream > 0 && c.Stream != nil {
		p.StreamSessions = map[string]int64{}
		for _, k := range c.Stream.Kinds {
			p.StreamSessions[k] = int64(c.Stream.RowBudget) / c.Stream.rows(streamdriver.Kind(k))
		}
	}
	return p, nil
}
