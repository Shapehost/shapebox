package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/metrics"
)

// Route classes are a closed enumeration: paths, project, machine, node and
// user identifiers never become label values.
var (
	routeClasses     = []string{"health", "static", "auth", "node", "admin", "project", "events", "websocket"}
	streamingClasses = []string{"events", "websocket"}
	backgroundLoops  = []string{"exec_private_purge", "file_private_purge", "idle_reconcile", "metrics_snapshot"}
	capacityKinds    = []string{"vcpu", "memory_mib", "disk_mib"}
)

const (
	metricsSnapshotInterval = 30 * time.Second
	metricsSnapshotTimeout  = 5 * time.Second
	controlPlaneSeriesCap   = 1024
)

type observabilitySource interface {
	ObservabilitySnapshot(context.Context) (machines.ObservabilityCounts, error)
}

type controlPlaneMetrics struct {
	registry          *metrics.Registry
	http              *metrics.HTTPInstrument
	loopDuration      *metrics.HistogramVec
	loopFailures      *metrics.CounterVec
	operations        *metrics.GaugeVec
	nodes             *metrics.GaugeVec
	allocatable       *metrics.GaugeVec
	reserved          *metrics.GaugeVec
	reservedMachines  *metrics.Gauge
	maintenanceNodes  *metrics.Gauge
	outboxPending     *metrics.Gauge
	outboxOldest      *metrics.Gauge
	snapshotTimestamp *metrics.Gauge
}

func newControlPlaneMetrics() (*controlPlaneMetrics, error) {
	r := metrics.NewRegistry(controlPlaneSeriesCap)
	m := &controlPlaneMetrics{registry: r}
	var err error
	if m.http, err = metrics.NewHTTPInstrument(r, "agents_cloud", routeClasses, streamingClasses, routeClass); err != nil {
		return nil, err
	}
	if err = metrics.RegisterBuildInfo(r, "agents_cloud", "control-plane"); err != nil {
		return nil, err
	}
	loopBuckets := []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
	if m.loopDuration, err = r.NewHistogram(metrics.Opts{Name: "agents_cloud_background_loop_duration_seconds", Help: "Duration of one control-plane background loop step.", Labels: []string{"loop"}, MaxSeries: len(backgroundLoops)}, loopBuckets); err != nil {
		return nil, err
	}
	if m.loopFailures, err = r.NewCounter(metrics.Opts{Name: "agents_cloud_background_loop_failures_total", Help: "Failed control-plane background loop steps.", Labels: []string{"loop"}, MaxSeries: len(backgroundLoops)}); err != nil {
		return nil, err
	}
	for _, loop := range backgroundLoops {
		m.loopFailures.With(loop).Add(0)
	}
	if m.operations, err = r.NewGauge(metrics.Opts{Name: "agents_cloud_operations", Help: "Operations in PostgreSQL by bounded type and status.", Labels: []string{"type", "status"}, MaxSeries: (len(machines.OperationTypes) + 2) * (len(machines.OperationStatuses) + 1)}); err != nil {
		return nil, err
	}
	if m.nodes, err = r.NewGauge(metrics.Opts{Name: "agents_cloud_nodes", Help: "Enrolled nodes by derived inventory state.", Labels: []string{"state"}, MaxSeries: len(machines.NodeStates) + 1}); err != nil {
		return nil, err
	}
	if m.allocatable, err = r.NewGauge(metrics.Opts{Name: "agents_cloud_capacity_allocatable", Help: "Configured capacity summed over non-revoked nodes outside maintenance (vCPU, MiB).", Labels: []string{"resource"}, MaxSeries: len(capacityKinds)}); err != nil {
		return nil, err
	}
	if m.reserved, err = r.NewGauge(metrics.Opts{Name: "agents_cloud_capacity_reserved", Help: "Capacity reserved by admission accounting summed over all nodes (vCPU, MiB).", Labels: []string{"resource"}, MaxSeries: len(capacityKinds)}); err != nil {
		return nil, err
	}
	gauge := func(name, help string) (*metrics.Gauge, error) {
		g, e := r.NewGauge(metrics.Opts{Name: name, Help: help})
		if e != nil {
			return nil, e
		}
		return g.With(), nil
	}
	if m.reservedMachines, err = gauge("agents_cloud_capacity_reserved_machines", "Machines holding an unreleased reservation."); err != nil {
		return nil, err
	}
	if m.maintenanceNodes, err = gauge("agents_cloud_nodes_maintenance", "Non-revoked nodes whose capacity is in maintenance."); err != nil {
		return nil, err
	}
	if m.outboxPending, err = gauge("agents_cloud_outbox_pending_events", "Undelivered outbox events."); err != nil {
		return nil, err
	}
	if m.outboxOldest, err = gauge("agents_cloud_outbox_oldest_pending_age_seconds", "Age of the oldest undelivered outbox event."); err != nil {
		return nil, err
	}
	if m.snapshotTimestamp, err = gauge("agents_cloud_observability_snapshot_timestamp_seconds", "Unix time of the last successful PostgreSQL aggregate snapshot; 0 before the first."); err != nil {
		return nil, err
	}
	return m, nil
}

// observeLoop records one background step. failed must already exclude
// shutdown cancellation.
func (m *controlPlaneMetrics) observeLoop(loop string, start time.Time, failed bool) {
	if m == nil {
		return
	}
	m.loopDuration.With(loop).Observe(time.Since(start).Seconds())
	if failed {
		m.loopFailures.With(loop).Inc()
	}
}

func (m *controlPlaneMetrics) apply(s machines.ObservabilityCounts, now time.Time) {
	ops := make([]metrics.Sample, 0, len(s.Operations))
	for _, o := range s.Operations {
		ops = append(ops, metrics.Sample{Labels: []string{o.Type, o.Status}, Value: float64(o.Count)})
	}
	m.operations.Replace(ops)
	nodes := make([]metrics.Sample, 0, len(s.Nodes))
	for _, n := range s.Nodes {
		nodes = append(nodes, metrics.Sample{Labels: []string{n.State}, Value: float64(n.Count)})
	}
	m.nodes.Replace(nodes)
	resources := func(r machines.Resources) []metrics.Sample {
		return []metrics.Sample{{Labels: []string{"vcpu"}, Value: float64(r.VCPUs)}, {Labels: []string{"memory_mib"}, Value: float64(r.MemoryMiB)}, {Labels: []string{"disk_mib"}, Value: float64(r.DiskMiB)}}
	}
	m.allocatable.Replace(resources(s.Allocatable))
	m.reserved.Replace(resources(s.Reserved))
	m.reservedMachines.Set(float64(s.ReservedMachines))
	m.maintenanceNodes.Set(float64(s.MaintenanceNodes))
	m.outboxPending.Set(float64(s.OutboxPending))
	m.outboxOldest.Set(s.OutboxOldestPendingSeconds)
	m.snapshotTimestamp.Set(float64(now.Unix()))
}

// refreshOnce never logs database errors: they may contain private values.
func (m *controlPlaneMetrics) refreshOnce(ctx context.Context, source observabilitySource) {
	start := time.Now()
	batch, cancel := context.WithTimeout(ctx, metricsSnapshotTimeout)
	snapshot, err := source.ObservabilitySnapshot(batch)
	cancel()
	failed := err != nil && ctx.Err() == nil
	m.observeLoop("metrics_snapshot", start, failed)
	if err == nil {
		m.apply(snapshot, time.Now())
	} else if failed {
		fmt.Fprintln(os.Stderr, "Metrics snapshot deferred")
	}
}

// refresh keeps database-derived gauges current; scrapes never query PostgreSQL.
func (m *controlPlaneMetrics) refresh(ctx context.Context, source observabilitySource) {
	ticker := time.NewTicker(metricsSnapshotInterval)
	defer ticker.Stop()
	for {
		m.refreshOnce(ctx, source)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// routeClass maps a request to a closed set of classes without retaining it.
func routeClass(r *http.Request) string {
	p := ""
	if r.URL != nil {
		p = r.URL.Path
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return "websocket"
	}
	switch {
	case p == "/healthz":
		return "health"
	case p == "/v1/login" || p == "/v1/bootstrap" || p == "/v1/logout" || p == "/v1/session" || strings.HasPrefix(p, "/v1/account/") || strings.HasPrefix(p, "/v1/oidc/"):
		return "auth"
	case p == "/v1/nodes" && r.Method == http.MethodGet:
		return "admin"
	case strings.HasPrefix(p, "/v1/nodes/") || strings.HasPrefix(p, "/v1/node-enrollments/") || strings.HasPrefix(p, "/v1/node-certificate-recoveries/"):
		return "node"
	case p == "/v1/node-enrollments" || p == "/v1/node-certificate-recoveries":
		return "node"
	case hasRoutePrefix(p, "/v1/admin") || hasRoutePrefix(p, "/v1/node-artifact-policies") || hasRoutePrefix(p, "/v1/publication-quotas") || hasRoutePrefix(p, "/v1/project-quotas") || hasRoutePrefix(p, "/v1/checkpoint-transition-policies") || hasRoutePrefix(p, "/v1/node-capacities") || hasRoutePrefix(p, "/v1/machine-templates"):
		return "admin"
	case strings.HasPrefix(p, "/v1/projects/") && strings.HasSuffix(p, "/events"):
		return "events"
	case hasRoutePrefix(p, "/v1/projects"):
		return "project"
	case !strings.HasPrefix(p, "/v1/") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		return "static"
	}
	return "other"
}

func hasRoutePrefix(p, prefix string) bool { return p == prefix || strings.HasPrefix(p, prefix+"/") }
