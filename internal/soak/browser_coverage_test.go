package soak

import (
	"github.com/shapehost/shapebox/internal/streamdriver"
	"strings"
	"testing"
	"time"
)

func TestSharedBrowserCoverage(t *testing.T) {
	a, b := overlapping()
	rec := func(m int) StreamRecord {
		return StreamRecord{Time: at(m), Phase: PhaseSteady, Worker: 1, Machine: "m00001", Result: streamdriver.Result{Kind: streamdriver.Terminal, Streams: 1, Steps: 1, Latency: testStepLatency(1)}}
	}
	a.streamKinds = []string{"terminal"}
	b.streamKinds = []string{"terminal", "file"}
	a.streams = []StreamRecord{rec(3), rec(5), rec(8)}
	b.streams = []StreamRecord{rec(7), rec(9), rec(10), rec(12)}
	b.streams[1].Steps = 0
	b.streams[1].Latency = streamdriver.Histogram{}
	da, db := writeRun(t, a), writeRun(t, b)
	one, err := BuildReport(da)
	if err != nil || one.Observation == nil || len(one.Observation.Browser) != 1 || one.Observation.Browser[0].Completions != 3 {
		t.Fatal("single-run completions", err)
	}
	both, err := Combine([]string{db, da})
	if err != nil || both.Observation == nil || len(both.Observation.Browser) != 3 {
		t.Fatal("combined coverage", err)
	}
	rows := both.Observation.Browser
	if rows[0].Completions != 2 || rows[0].Longest != 3*time.Minute || rows[1].Completions != 1 || !rows[1].From.Equal(at(7)) || !rows[1].To.Equal(at(10)) || rows[2].Completions != 0 || rows[2].Longest != 5*time.Minute {
		t.Fatal(rows)
	}
	if !strings.Contains(Markdown(both), "| B | file | 0 | 5m0s |") {
		t.Fatal("missing idle kind")
	}
	both.RequireBrowserCoverage(5 * time.Minute)
	if both.Pass || both.Checks[len(both.Checks)-1].Status != "fail" {
		t.Fatal("peer covered missing kind")
	}
	for _, d := range []time.Duration{3 * time.Minute, 3*time.Minute - time.Nanosecond} {
		r := Report{Pass: true, Observation: &ObservationWindow{Browser: rows[:2]}}
		r.RequireBrowserCoverage(d)
		if r.Pass != (d == 3*time.Minute) {
			t.Fatal(d, r.Checks)
		}
	}
}

func TestBrowserCoverageRequiresMatchedTraffic(t *testing.T) {
	a, _ := overlapping()
	a.streams = []StreamRecord{{Time: at(6), Phase: PhaseSteady, Worker: 1, Machine: "m00001", Result: streamdriver.Result{Kind: streamdriver.Terminal, Streams: 1, Steps: 1, Latency: testStepLatency(1)}}}
	a.explicitStreamEvents = true
	r, err := BuildReport(writeRun(t, a))
	if err != nil || r.Observation == nil || len(r.Observation.Browser) != 3 {
		t.Fatal("default kinds", err)
	}
	for _, row := range r.Observation.Browser {
		if row.Completions != 0 {
			t.Fatal(row)
		}
	}
}

func TestBrowserCoverageRejectsInvalidKinds(t *testing.T) {
	a, b := overlapping()
	a.streams = []StreamRecord{}
	for _, kinds := range [][]string{{"terminal", "terminal"}, {"unsupported|kind"}} {
		a.streamKinds = kinds
		dir := writeRun(t, a)
		if _, err := BuildReport(dir); err == nil {
			t.Fatal("accepted invalid kinds")
		}
		if _, err := Combine([]string{dir, writeRun(t, b)}); err == nil {
			t.Fatal("pooled invalid kinds")
		}
	}
}
