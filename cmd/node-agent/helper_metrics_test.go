package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

func helperReply(started time.Time, fds int64, launch hostruntime.LaunchStageSnapshot) localhelper.ProcessMetrics {
	return localhelper.ProcessMetrics{Version: 1, Scope: "helper_process", StartedAt: started, OpenFDs: fds, MaxFDs: 1024, Goroutines: 12, Launch: launch}
}

func mustContain(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Fatalf("missing %q:\n%s", w, out)
		}
	}
}

// The node re-exports helper polls as deltas: the first reply is a baseline,
// later replies add what changed, a helper restart counts all of the new
// helper's counts, a decrease is ignored, and a failed or REV_S3 poll makes
// the process gauges unknown without touching the counters (OPS-10).
func TestHelperPollDeltas(t *testing.T) {
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, scrapeNode(t, m),
		"shapebox_node_helper_open_fds NaN",
		"shapebox_node_helper_max_fds NaN",
		"shapebox_node_helper_goroutines NaN",
		"shapebox_node_helper_process_metrics_up NaN",
		`shapebox_node_helper_launches_total{path="resume",outcome="canceled"} 0`,
		`shapebox_node_helper_launch_stage_failures_total{path="start",stage="guest_ready"} 0`,
		`shapebox_node_helper_launch_stage_seconds_count{path="resume",stage="snapshot_load"} 0`,
	)
	gi := 9 // guest_ready
	if hostruntime.LaunchStages[gi] != "guest_ready" {
		t.Fatal("stage order changed")
	}
	t0 := time.Unix(100, 0)
	var a hostruntime.LaunchStageSnapshot
	a.Stages[0][gi].Buckets[6] = 5 // history from before the node started
	a.Launches[0][0] = 5
	m.observeHelper(helperReply(t0, 40, a), nil)
	mustContain(t, scrapeNode(t, m),
		"shapebox_node_helper_open_fds 40",
		"shapebox_node_helper_max_fds 1024",
		"shapebox_node_helper_goroutines 12",
		"shapebox_node_helper_process_metrics_up 1",
		`shapebox_node_helper_launches_total{path="start",outcome="success"} 0`,
		`shapebox_node_helper_launch_stage_seconds_count{path="start",stage="guest_ready"} 0`,
	)
	b := a
	b.Stages[0][gi].Buckets[6] += 1
	b.Stages[0][gi].Nanoseconds += uint64(2 * time.Second)
	b.Stages[0][gi].Overflow += 1
	b.Stages[0][gi].Nanoseconds += uint64(100 * time.Second)
	b.Stages[1][gi].Failures = 2
	b.Launches[0][0] += 2
	b.Launches[1][1] = 2
	m.observeHelper(helperReply(t0, 41, b), nil)
	mustContain(t, scrapeNode(t, m),
		`shapebox_node_helper_launch_stage_seconds_bucket{path="start",stage="guest_ready",le="1"} 0`,
		`shapebox_node_helper_launch_stage_seconds_bucket{path="start",stage="guest_ready",le="2.5"} 1`,
		`shapebox_node_helper_launch_stage_seconds_bucket{path="start",stage="guest_ready",le="90"} 1`,
		`shapebox_node_helper_launch_stage_seconds_bucket{path="start",stage="guest_ready",le="+Inf"} 2`,
		`shapebox_node_helper_launch_stage_seconds_sum{path="start",stage="guest_ready"} 102`,
		`shapebox_node_helper_launch_stage_failures_total{path="resume",stage="guest_ready"} 2`,
		`shapebox_node_helper_launches_total{path="start",outcome="success"} 2`,
		`shapebox_node_helper_launches_total{path="resume",outcome="failure"} 2`,
	)
	// A stale reply must not rewind the baseline. Repeating the last good
	// reply after it must not double count launches or histogram observations.
	m.observeHelper(helperReply(t0, 41, a), nil)
	stale := scrapeNode(t, m)
	m.observeHelper(helperReply(t0, 42, b), nil)
	mustContain(t, scrapeNode(t, m),
		`shapebox_node_helper_launches_total{path="start",outcome="success"} 2`,
		`shapebox_node_helper_launch_stage_failures_total{path="resume",stage="guest_ready"} 2`,
		`shapebox_node_helper_launch_stage_seconds_count{path="start",stage="guest_ready"} 2`,
		`shapebox_node_helper_launch_stage_seconds_sum{path="start",stage="guest_ready"} 102`,
		"shapebox_node_helper_open_fds 42", "shapebox_node_helper_process_metrics_up 1")
	mustContain(t, stale, "shapebox_node_helper_process_metrics_up 0",
		"shapebox_node_helper_open_fds NaN", "shapebox_node_helper_max_fds NaN",
		"shapebox_node_helper_goroutines NaN",
		`shapebox_node_helper_launches_total{path="start",outcome="success"} 2`)
	// A restarted helper: every count is new.
	var c hostruntime.LaunchStageSnapshot
	c.Launches[0][2] = 1
	c.Launches[0][0] = 1
	m.observeHelper(helperReply(t0.Add(time.Hour), 9, c), nil)
	mustContain(t, scrapeNode(t, m),
		`shapebox_node_helper_launches_total{path="start",outcome="success"} 3`,
		`shapebox_node_helper_launches_total{path="start",outcome="canceled"} 1`,
		"shapebox_node_helper_open_fds 9",
	)
	// A REV_S3 helper answers the unknown route with 400: unknown, nothing counted.
	m.observeHelper(localhelper.ProcessMetrics{}, errors.New("invalid probe request"))
	out := scrapeNode(t, m)
	mustContain(t, out, "shapebox_node_helper_open_fds NaN", "shapebox_node_helper_max_fds NaN", "shapebox_node_helper_process_metrics_up 0", `shapebox_node_helper_launches_total{path="start",outcome="success"} 3`)
	// An invalid reply is unknown too; -1 from the helper is NaN.
	m.observeHelper(localhelper.ProcessMetrics{Version: 2}, nil)
	mustContain(t, scrapeNode(t, m), "shapebox_node_helper_goroutines NaN", "shapebox_node_helper_process_metrics_up 0")
	m.observeHelper(localhelper.ProcessMetrics{Version: 1, Scope: "helper_process", StartedAt: t0.Add(time.Hour), OpenFDs: 3, MaxFDs: -1, Goroutines: 2, Launch: c}, nil)
	mustContain(t, scrapeNode(t, m), "shapebox_node_helper_max_fds NaN", "shapebox_node_helper_open_fds 3")
	if m.registry.Refused() != 0 {
		t.Fatal("refused series")
	}
	var nilMetrics *nodeMetrics
	nilMetrics.observeHelper(helperReply(t0, 1, a), nil)
}

// The poll loop polls at once, before its first interval, and ends with ctx.
func TestHelperPollLoop(t *testing.T) {
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls := make(chan struct{}, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// An hour-long interval: only the immediate first poll can happen.
		m.pollHelper(ctx, time.Hour, func(context.Context) (localhelper.ProcessMetrics, error) {
			calls <- struct{}{}
			return helperReply(time.Unix(1, 0), 77, hostruntime.LaunchStageSnapshot{}), nil
		})
	}()
	select {
	case <-calls:
	case <-time.After(5 * time.Second):
		t.Fatal("no poll at start")
	}
	for i := 0; i < 100 && !strings.Contains(scrapeNode(t, m), "shapebox_node_helper_open_fds 77"); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("poll loop did not end")
	}
	mustContain(t, scrapeNode(t, m), "shapebox_node_helper_open_fds 77")
	m.pollHelper(ctx, time.Millisecond, nil)
}

// Relay traffic is counted by relay kind and direction only; an unknown kind
// is "other", which is not exported until seen.
func TestRelayTrafficMetrics(t *testing.T) {
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	if out := scrapeNode(t, m); strings.Contains(out, `relay="other"`) {
		t.Fatalf("other exported before seen:\n%s", out)
	}
	o := m.relayTraffic()
	o.Connections(nodeclient.RelayDesktop, 1)
	o.Connections(nodeclient.RelayDesktop, 1)
	o.Connections(nodeclient.RelayDesktop, -1)
	o.Bytes(nodeclient.RelayDesktop, 100, 0)
	o.Bytes(nodeclient.RelayDesktop, 0, 7)
	o.Bytes(nodeclient.RelayFileStream, 5, 6)
	o.Bytes("m-123/project", 1, 2)
	o.Connections("m-123/project", 1)
	out := scrapeNode(t, m)
	mustContain(t, out,
		`shapebox_node_relay_connections{relay="desktop"} 1`,
		`shapebox_node_relay_connections{relay="terminal"} 0`,
		`shapebox_node_relay_bytes_total{relay="desktop",direction="received"} 100`,
		`shapebox_node_relay_bytes_total{relay="desktop",direction="sent"} 7`,
		`shapebox_node_relay_bytes_total{relay="file_stream",direction="received"} 5`,
		`shapebox_node_relay_bytes_total{relay="file_stream",direction="sent"} 6`,
		`shapebox_node_relay_bytes_total{relay="other",direction="sent"} 2`,
		`shapebox_node_relay_connections{relay="other"} 1`,
	)
	if strings.Contains(out, "m-123") {
		t.Fatal("relay identifier leaked into a label")
	}
	var nilMetrics *nodeMetrics
	if o := nilMetrics.relayTraffic(); o.Bytes != nil || o.Connections != nil {
		t.Fatal("nil metrics installed an observer")
	}
}
