package main

import (
	"context"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// Helper-side metrics (OPS-10). The helper serves its own counts on
// localhelper.ProcessMetricsPath; the node agent polls it and re-exports
// them here, because the helper has no listener of its own. Relay traffic is
// counted in the node agent itself, on the relay connections it dials.

var relayDirections = []string{"received", "sent"}

// helperPollInterval matches the run-loop refresh of the other node values.
const helperPollInterval = 30 * time.Second

// helperProcessValues are the last helper process gauges; NaN when unknown
// (no reply yet, the last poll failed, or a helper without the route).
type helperProcessValues struct {
	openFDs, maxFDs, goroutines atomic.Uint64 // float64 bits
	// up is 1 after a valid poll, 0 after a failed or invalid one, NaN
	// before the first poll or without a helper socket. NaN gauges make
	// the fd alert quiet, so up == 0 is the signal that it is blind.
	up atomic.Uint64
}

func (h *helperProcessValues) set(fds, max, goroutines float64) {
	h.openFDs.Store(math.Float64bits(fds))
	h.maxFDs.Store(math.Float64bits(max))
	h.goroutines.Store(math.Float64bits(goroutines))
}

type helperLaunchState struct {
	mu        sync.Mutex
	started   time.Time
	last      hostruntime.LaunchStageSnapshot
	baselined bool
}

func knownCount(v int64) float64 {
	if v < 0 {
		return math.NaN()
	}
	return float64(v)
}

func registerHelperMetrics(r *metrics.Registry, m *nodeMetrics) error {
	m.helperProcess.set(math.NaN(), math.NaN(), math.NaN())
	m.helperProcess.up.Store(math.Float64bits(math.NaN()))
	for _, d := range []struct {
		name, help string
		v          *atomic.Uint64
	}{
		{"shapebox_node_helper_open_fds", "Open file descriptors of the privileged helper process, from its last poll (NaN when unknown).", &m.helperProcess.openFDs},
		{"shapebox_node_helper_max_fds", "Soft RLIMIT_NOFILE of the privileged helper process, from its last poll (NaN when unknown).", &m.helperProcess.maxFDs},
		{"shapebox_node_helper_goroutines", "Goroutines of the privileged helper process, from its last poll (NaN when unknown).", &m.helperProcess.goroutines},
		{"shapebox_node_helper_process_metrics_up", "1 when the last helper process metrics poll succeeded, 0 when it failed (NaN before the first poll or without a helper socket).", &m.helperProcess.up},
	} {
		v := d.v
		if err := r.NewGaugeFunc(d.name, d.help, func() float64 { return math.Float64frombits(v.Load()) }); err != nil {
			return err
		}
	}
	var err error
	if m.launchStages, err = r.NewHistogram(metrics.Opts{Name: "shapebox_node_helper_launch_stage_seconds", Help: "Host-observed runtime launch stage durations measured by the helper, by launch path and stage (completed stages only).", Labels: []string{"path", "stage"}, MaxSeries: len(hostruntime.LaunchPaths) * len(hostruntime.LaunchStages)}, hostruntime.LaunchStageBuckets[:]); err != nil {
		return err
	}
	if m.launchFailures, err = r.NewCounter(metrics.Opts{Name: "shapebox_node_helper_launch_stage_failures_total", Help: "Runtime launches that failed in a stage, by launch path and stage, measured by the helper.", Labels: []string{"path", "stage"}, MaxSeries: len(hostruntime.LaunchPaths) * len(hostruntime.LaunchStages)}); err != nil {
		return err
	}
	if m.launches, err = r.NewCounter(metrics.Opts{Name: "shapebox_node_helper_launches_total", Help: "Runtime launches finished by the helper, by launch path and outcome.", Labels: []string{"path", "outcome"}, MaxSeries: len(hostruntime.LaunchPaths) * len(hostruntime.LaunchOutcomes)}); err != nil {
		return err
	}
	// Every series is exported from start, so increase() sees the first event
	// and dashboards can select any stage (OPS-04 convention).
	for _, p := range hostruntime.LaunchPaths {
		for _, s := range hostruntime.LaunchStages {
			m.launchStages.With(p, s)
			m.launchFailures.With(p, s).Add(0)
		}
		for _, o := range hostruntime.LaunchOutcomes {
			m.launches.With(p, o).Add(0)
		}
	}
	if m.relayBytes, err = r.NewCounter(metrics.Opts{Name: "shapebox_node_relay_bytes_total", Help: "Bytes on the node's relay connections to the control plane (TLS and WebSocket framing included), by relay kind and direction.", Labels: []string{"relay", "direction"}, MaxSeries: (len(relayKinds) + 1) * len(relayDirections)}); err != nil {
		return err
	}
	if m.relayConns, err = r.NewGauge(metrics.Opts{Name: "shapebox_node_relay_connections", Help: "Open node relay connections to the control plane (control tunnels and data streams), by relay kind.", Labels: []string{"relay"}, MaxSeries: len(relayKinds) + 1}); err != nil {
		return err
	}
	m.relayByteHandles = map[string][2]*metrics.Counter{}
	m.relayConnHandles = map[string]*metrics.Gauge{}
	// The handles are fixed after registration, so the observer reads the
	// maps without a lock. An unknown kind ("other") is never expected and
	// is created only if seen.
	for _, k := range relayKinds {
		received, sent := m.relayBytes.With(k, "received"), m.relayBytes.With(k, "sent")
		received.Add(0)
		sent.Add(0)
		m.relayByteHandles[k] = [2]*metrics.Counter{received, sent}
		m.relayConnHandles[k] = m.relayConns.With(k)
		m.relayConnHandles[k].Set(0)
	}
	return nil
}

// relayTraffic is the nodeclient.RelayTrafficObserver installed when metrics
// are enabled.
func (m *nodeMetrics) relayTraffic() nodeclient.RelayTrafficObserver {
	if m == nil {
		return nodeclient.RelayTrafficObserver{}
	}
	return nodeclient.RelayTrafficObserver{
		Bytes: func(relay string, received, sent int) {
			h, ok := m.relayByteHandles[relay]
			if !ok {
				h = [2]*metrics.Counter{m.relayBytes.With("other", "received"), m.relayBytes.With("other", "sent")}
			}
			if received > 0 {
				h[0].Add(float64(received))
			}
			if sent > 0 {
				h[1].Add(float64(sent))
			}
		},
		Connections: func(relay string, delta int) {
			g, ok := m.relayConnHandles[relay]
			if !ok {
				g = m.relayConns.With("other")
			}
			g.Add(float64(delta))
		},
	}
}

// observeHelper applies one helper poll. A failed poll makes the process
// gauges unknown and keeps the launch counters. The first reply after the
// node agent starts only sets the baseline (counts from before the node
// started would otherwise appear as one burst); a changed helper start time
// means a helper restart, whose counts are all new.
func (m *nodeMetrics) observeHelper(p localhelper.ProcessMetrics, err error) {
	if m == nil {
		return
	}
	s := &m.helperLaunch
	s.mu.Lock()
	defer s.mu.Unlock()
	sameProcess := s.baselined && p.StartedAt.Equal(s.started)
	// A regressing snapshot is invalid. Keep the last good baseline or
	// the next successful poll will count the recovered range twice.
	if err != nil || !p.Valid() || (sameProcess && !launchMonotonic(s.last, p.Launch)) {
		m.helperProcess.set(math.NaN(), math.NaN(), math.NaN())
		m.helperProcess.up.Store(math.Float64bits(0))
		return
	}
	m.helperProcess.up.Store(math.Float64bits(1))
	m.helperProcess.set(knownCount(p.OpenFDs), knownCount(p.MaxFDs), knownCount(p.Goroutines))
	if !s.baselined {
		s.baselined, s.started, s.last = true, p.StartedAt, p.Launch
		return
	}
	base := s.last
	if !sameProcess {
		base = hostruntime.LaunchStageSnapshot{}
	}
	s.started, s.last = p.StartedAt, p.Launch
	m.addLaunchDelta(base, p.Launch)
}

func launchMonotonic(a, b hostruntime.LaunchStageSnapshot) bool {
	for p := range a.Stages {
		for st := range a.Stages[p] {
			x, y := a.Stages[p][st], b.Stages[p][st]
			if y.Overflow < x.Overflow || y.Nanoseconds < x.Nanoseconds || y.Failures < x.Failures {
				return false
			}
			for i := range x.Buckets {
				if y.Buckets[i] < x.Buckets[i] {
					return false
				}
			}
		}
		for o := range a.Launches[p] {
			if b.Launches[p][o] < a.Launches[p][o] {
				return false
			}
		}
	}
	return true
}

func (m *nodeMetrics) addLaunchDelta(a, b hostruntime.LaunchStageSnapshot) {
	for p, path := range hostruntime.LaunchPaths {
		for st, stage := range hostruntime.LaunchStages {
			x, y := a.Stages[p][st], b.Stages[p][st]
			counts := make([]uint64, len(y.Buckets))
			for i := range counts {
				counts[i] = y.Buckets[i] - x.Buckets[i]
			}
			m.launchStages.With(path, stage).AddBucketed(counts, y.Overflow-x.Overflow, float64(y.Nanoseconds-x.Nanoseconds)/1e9)
			if n := y.Failures - x.Failures; n > 0 {
				m.launchFailures.With(path, stage).Add(float64(n))
			}
		}
		for o, outcome := range hostruntime.LaunchOutcomes {
			if n := b.Launches[p][o] - a.Launches[p][o]; n > 0 {
				m.launches.With(path, outcome).Add(float64(n))
			}
		}
	}
}

// pollHelper polls the helper until ctx ends: once at start, then every
// interval. Each poll has its own short timeout inside fetch.
func (m *nodeMetrics) pollHelper(ctx context.Context, interval time.Duration, fetch func(context.Context) (localhelper.ProcessMetrics, error)) {
	if m == nil || fetch == nil {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		p, err := fetch(ctx)
		if ctx.Err() != nil {
			return
		}
		m.observeHelper(p, err)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
