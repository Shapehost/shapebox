package soak

import (
	"math"
	"testing"
	"time"
)

func TestPlanScheduling(t *testing.T) {
	cfg := testConfig(t, Target{Name: "cp", URL: "http://127.0.0.1:1"})
	cfg.Duration = Duration{72 * time.Hour}
	cfg.Workers, cfg.SessionWorkers, cfg.MaxMachines = 4, 4, 8
	cfg.SampleInterval, cfg.ThinkTime = Duration{time.Minute}, Duration{10 * time.Second}
	cfg.Settle, cfg.DrainTimeout = Duration{3 * time.Minute}, Duration{45 * time.Minute}
	cfg.SnapshotBudget = 64
	cfg.Mix.Stream = 1
	cfg.PollInterval = Duration{time.Second}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	p, err := cfg.Plan(0)
	if err != nil || p.Shared.Duration != 72*time.Hour || !p.Shared72 || p.PhaseBudget.Duration != 73*time.Hour+4*time.Minute ||
		p.Picks != 103680 || p.SessionPicks != 103680 || p.InboxScenario != 103688 || p.InboxLimit != 1024 ||
		p.SnapshotAttempts != 64 || !p.OverlapPossible || p.StreamSessions["file"] != 28 || p.StreamSessions["terminal"] != 900 {
		t.Fatal(p, err)
	}
	p, err = cfg.Plan(time.Nanosecond)
	if err != nil || p.Shared72 || p.Shared.Duration != 72*time.Hour-time.Nanosecond {
		t.Fatal("rounded up staggered run", p, err)
	}
	cfg.Duration.Duration += time.Nanosecond
	p, err = cfg.Plan(time.Nanosecond)
	if err != nil || !p.Shared72 || p.Picks != 103684 || p.PhaseBudget.Duration != 73*time.Hour+4*time.Minute+2*time.Nanosecond {
		t.Fatal(p, err)
	}
	cfg.Mix.Snapshot, cfg.Mix.SnapshotRestore = 0, 1
	cfg.Workers, cfg.MaxMachines = 3, 4
	cfg.ThinkTime = Duration{20 * time.Minute}
	p, err = cfg.Plan(73 * time.Hour)
	if err != nil || p.Shared.Duration != 0 || p.OverlapPossible || p.Picks != 651 {
		t.Fatal(p, err)
	}
	cfg.MaxMachines = 5
	p, err = cfg.Plan(0)
	if err != nil || !p.OverlapPossible {
		t.Fatal(p, err)
	}
	cfg.SnapshotBudget = 1
	p, err = cfg.Plan(0)
	if err != nil || p.OverlapPossible {
		t.Fatal(p, err)
	}
	cfg.SnapshotBudget = 64
	cfg.Workers = 2
	p, err = cfg.Plan(0)
	if err != nil || p.OverlapPossible {
		t.Fatal(p, err)
	}
	if _, err = cfg.Plan(-time.Second); err == nil {
		t.Fatal("negative spread accepted")
	}
	cfg.Duration = Duration{math.MaxInt64}
	if _, err = cfg.Plan(0); err == nil {
		t.Fatal("duration overflow accepted")
	}
	cfg.Duration, cfg.ThinkTime = Duration{math.MaxInt64 / 2}, Duration{time.Nanosecond}
	if _, err = cfg.Plan(0); err == nil {
		t.Fatal("pick overflow accepted")
	}
}

func TestPlanFileSessionLifetime(t *testing.T) {
	for _, duration := range []time.Duration{12*time.Hour - streamLoginMargin, 72 * time.Hour, math.MaxInt64} {
		s := StreamConfig{Kinds: []string{"file"}, SessionDuration: Duration{duration}}
		if s.validate("project", math.MaxInt64) == nil {
			t.Fatal("accepted impossible session", duration)
		}
	}
	s := StreamConfig{Kinds: []string{"file"}, SessionDuration: Duration{11 * time.Hour}}
	if err := s.validate("project", 12*time.Hour); err != nil {
		t.Fatal(err)
	}
	api := fileStreamAPI(t)
	if _, err := api.pin(t.Context(), 2*time.Hour, 2); err == nil || len(api.pins) != 0 || api.requests != 0 {
		t.Fatal("reserved transfer slots despite insufficient replacement lifetime")
	}
}
