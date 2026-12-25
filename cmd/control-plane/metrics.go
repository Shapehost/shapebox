package main

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/securityepoch"
)

// Route classes are a closed enumeration: paths, project, machine, node and
// user identifiers never become label values.
var (
	routeClasses     = []string{"health", "static", "auth", "node", "admin", "project", "events", "websocket"}
	streamingClasses = []string{"events", "websocket"}
	backgroundLoops  = []string{"exec_private_purge", "exec_job_private_purge", "file_private_purge", "idle_reconcile", "upgrade_expiry", "session_record_retention", "outbox_prune", "metrics_snapshot"}
	capacityKinds    = []string{"vcpu", "memory_mib", "disk_mib"}
)

const (
	metricsSnapshotInterval = 30 * time.Second
	metricsSnapshotTimeout  = 5 * time.Second
	controlPlaneSeriesCap   = 1024
	// stepSampleBatch bounds operation_transitions rows read per refresh.
	stepSampleBatch = 2048
)

// stepBuckets cover sub-second admission steps through hour-long transfers.
var stepBuckets = []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 30, 60, 120, 300, 600, 1800, 3600}

type observabilitySource interface {
	ObservabilitySnapshot(context.Context) (machines.ObservabilityCounts, error)
	OperationStepSamples(context.Context, machines.StepCursor, int) ([]machines.StepSample, machines.StepCursor, error)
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
	outboxPruned      *metrics.Counter
	outboxPending     *metrics.Gauge
	outboxOldest      *metrics.Gauge
	snapshotTimestamp *metrics.Gauge
	machineStates     *metrics.GaugeVec
	checkpointStates  *metrics.GaugeVec
	snapshotStates    *metrics.GaugeVec
	holds             *metrics.GaugeVec
	holdDisk          *metrics.GaugeVec
	sessions          *metrics.GaugeVec
	strandedTombs     *metrics.GaugeVec
	refusedCancels    *metrics.GaugeVec
	rotationDue       *metrics.Gauge
	// Terminal publication restore failures (SNP-56 (a)).
	restoreTerminal         *metrics.GaugeVec
	restoreUnreleased       *metrics.Gauge
	restoreUnreleasedOldest *metrics.Gauge
	steps                   *metrics.HistogramVec
	// Alerting-minimum gauges (OPS-04, docs/runbooks/alerts.md).
	heartbeatStale   *metrics.Gauge
	certMinRemaining atomic.Uint64 // float64 bits; NaN when unknown
	hostStack        *metrics.GaugeVec
	// Release security floor (REL-05 A3), report only.
	securityFloor      *metrics.Gauge
	nodesSecurity      *metrics.GaugeVec
	nodesBelowFloor    *metrics.Gauge
	resumeFailures     *metrics.GaugeVec
	retirementsPending *metrics.Gauge
	retirementOldest   *metrics.Gauge
	suspendingOldest   *metrics.Gauge
	suspendFailures    *metrics.Gauge
	revokedHolds       *metrics.GaugeVec
	revokedHoldDisk    *metrics.GaugeVec
	databaseReadOnly   *metrics.Gauge
	// Retention table sizes and the opt-in outbox size threshold (OPS-12).
	tableBytes       *metrics.GaugeVec
	tableRows        *metrics.GaugeVec
	tableStatsAge    *metrics.GaugeVec
	outboxAlertBytes atomic.Uint64 // float64 bits; NaN when unset
	// Authority expiry (OPS-05 K0), read from the loaded material.
	authority *authorityMetrics
	// Preview certificate expiry and reload (SEC-74).
	previewCert *previewCertMetrics

	stepMu     sync.Mutex
	stepCursor machines.StepCursor
}

func newControlPlaneMetrics() (*controlPlaneMetrics, error) {
	r := metrics.NewRegistry(controlPlaneSeriesCap)
	m := &controlPlaneMetrics{registry: r}
	var err error
	if m.http, err = metrics.NewHTTPInstrument(r, "shapebox", routeClasses, streamingClasses, routeClass); err != nil {
		return nil, err
	}
	if err = metrics.RegisterBuildInfo(r, "shapebox", "control-plane"); err != nil {
		return nil, err
	}
	if err = metrics.RegisterProcessMetrics(r, "shapebox"); err != nil {
		return nil, err
	}
	loopBuckets := []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
	if m.loopDuration, err = r.NewHistogram(metrics.Opts{Name: "shapebox_background_loop_duration_seconds", Help: "Duration of one control-plane background loop step.", Labels: []string{"loop"}, MaxSeries: len(backgroundLoops)}, loopBuckets); err != nil {
		return nil, err
	}
	if m.loopFailures, err = r.NewCounter(metrics.Opts{Name: "shapebox_background_loop_failures_total", Help: "Failed control-plane background loop steps.", Labels: []string{"loop"}, MaxSeries: len(backgroundLoops)}); err != nil {
		return nil, err
	}
	for _, loop := range backgroundLoops {
		m.loopFailures.With(loop).Add(0)
	}
	if m.operations, err = r.NewGauge(metrics.Opts{Name: "shapebox_operations", Help: "Operations in PostgreSQL by bounded type and status.", Labels: []string{"type", "status"}, MaxSeries: (len(machines.OperationTypes) + 2) * (len(machines.OperationStatuses) + 1)}); err != nil {
		return nil, err
	}
	if m.nodes, err = r.NewGauge(metrics.Opts{Name: "shapebox_nodes", Help: "Enrolled nodes by derived inventory state.", Labels: []string{"state"}, MaxSeries: len(machines.NodeStates) + 1}); err != nil {
		return nil, err
	}
	if m.allocatable, err = r.NewGauge(metrics.Opts{Name: "shapebox_capacity_allocatable", Help: "Configured capacity summed over non-revoked nodes outside maintenance (vCPU, MiB).", Labels: []string{"resource"}, MaxSeries: len(capacityKinds)}); err != nil {
		return nil, err
	}
	if m.reserved, err = r.NewGauge(metrics.Opts{Name: "shapebox_capacity_reserved", Help: "Capacity reserved by admission accounting summed over all nodes (vCPU, MiB).", Labels: []string{"resource"}, MaxSeries: len(capacityKinds)}); err != nil {
		return nil, err
	}
	gauge := func(name, help string) (*metrics.Gauge, error) {
		g, e := r.NewGauge(metrics.Opts{Name: name, Help: help})
		if e != nil {
			return nil, e
		}
		return g.With(), nil
	}
	if m.reservedMachines, err = gauge("shapebox_capacity_reserved_machines", "Machines holding an unreleased reservation."); err != nil {
		return nil, err
	}
	if m.maintenanceNodes, err = gauge("shapebox_nodes_maintenance", "Non-revoked nodes whose capacity is in maintenance."); err != nil {
		return nil, err
	}
	pruned, err := r.NewCounter(metrics.Opts{Name: "shapebox_outbox_pruned_total", Help: "Runtime observation outbox rows deleted by this control plane."})
	if err != nil {
		return nil, err
	}
	m.outboxPruned = pruned.With()
	if m.outboxPending, err = gauge("shapebox_outbox_pending_events", "Undelivered outbox events."); err != nil {
		return nil, err
	}
	if m.outboxOldest, err = gauge("shapebox_outbox_oldest_pending_age_seconds", "Age of the oldest undelivered outbox event."); err != nil {
		return nil, err
	}
	if m.machineStates, err = r.NewGauge(metrics.Opts{Name: "shapebox_machines", Help: "Machines by bounded observed state.", Labels: []string{"state"}, MaxSeries: len(machines.MachineStates) + 1}); err != nil {
		return nil, err
	}
	if m.checkpointStates, err = r.NewGauge(metrics.Opts{Name: "shapebox_checkpoints", Help: "Managed checkpoints by bounded state.", Labels: []string{"state"}, MaxSeries: len(machines.CheckpointStates) + 1}); err != nil {
		return nil, err
	}
	if m.snapshotStates, err = r.NewGauge(metrics.Opts{Name: "shapebox_snapshots", Help: "Disk snapshots by bounded state.", Labels: []string{"state"}, MaxSeries: len(machines.SnapshotStates) + 1}); err != nil {
		return nil, err
	}
	if m.holds, err = r.NewGauge(metrics.Opts{Name: "shapebox_storage_holds", Help: "Unreleased reservations and storage holds by kind (admission accounting tables).", Labels: []string{"kind"}, MaxSeries: len(machines.HoldKinds)}); err != nil {
		return nil, err
	}
	if m.holdDisk, err = r.NewGauge(metrics.Opts{Name: "shapebox_storage_holds_disk_mib", Help: "Disk MiB held by unreleased reservations and storage holds by kind.", Labels: []string{"kind"}, MaxSeries: len(machines.HoldKinds)}); err != nil {
		return nil, err
	}
	if m.sessions, err = r.NewGauge(metrics.Opts{Name: "shapebox_sessions_active", Help: "Unexpired, unrevoked interactive sessions by kind.", Labels: []string{"kind"}, MaxSeries: len(machines.SessionKinds) + 1}); err != nil {
		return nil, err
	}
	if m.strandedTombs, err = r.NewGauge(metrics.Opts{Name: "shapebox_publication_tombstones_stranded", Help: "Live, uncollected publication tombstones past grace that the collection hand-out will not give their collector, by derived reason.", Labels: []string{"reason"}, MaxSeries: len(machines.PublicationStrandedReasons) + 1}); err != nil {
		return nil, err
	}
	if m.refusedCancels, err = r.NewGauge(metrics.Opts{Name: "shapebox_publication_cancellations_refused", Help: "Canceling publications whose node refused to journal the cancellation, by typed reason.", Labels: []string{"reason"}, MaxSeries: len(machines.PublicationCancellationRefusalReasons) + 1}); err != nil {
		return nil, err
	}
	if m.restoreTerminal, err = r.NewGauge(metrics.Opts{Name: "shapebox_publication_restore_failures_terminal_recent", Help: "Publication restores that failed terminally (integrity_mismatch or store_missing at the attempt bound) within the last hour, by class (SNP-56).", Labels: []string{"class"}, MaxSeries: len(machines.PublicationRestoreTerminalClasses) + 1}); err != nil {
		return nil, err
	}
	if m.restoreUnreleased, err = gauge("shapebox_publication_restore_terminal_unreleased", "Terminally failed publication restores whose automatic abort is not yet released (SNP-56)."); err != nil {
		return nil, err
	}
	if m.restoreUnreleasedOldest, err = gauge("shapebox_publication_restore_terminal_unreleased_oldest_age_seconds", "Age of the oldest terminally failed publication restore whose abort is not yet released, from its terminal report; 0 when none (SNP-56)."); err != nil {
		return nil, err
	}
	if m.rotationDue, err = gauge("shapebox_publication_credential_rotation_due", "Publication credential holder rows of revoked nodes whose bucket credential is not recorded as rotated (report only)."); err != nil {
		return nil, err
	}
	if m.steps, err = r.NewHistogram(metrics.Opts{Name: "shapebox_operation_step_duration_seconds", Help: "Operation step durations from recorded transitions (queue, progress, execute, direct, total) by bounded class and outcome.", Labels: []string{"op_class", "step", "outcome"}, MaxSeries: len(machines.OperationClasses) * 11}, stepBuckets); err != nil {
		return nil, err
	}
	if m.heartbeatStale, err = gauge("shapebox_nodes_heartbeat_stale", "Non-revoked nodes whose last heartbeat is missing, in the future or at least two minutes old."); err != nil {
		return nil, err
	}
	// A gauge function, because Gauge.Set ignores NaN and a zero before the
	// first snapshot would read as an expired certificate.
	m.certMinRemaining.Store(math.Float64bits(math.NaN()))
	if err = r.NewGaugeFunc("shapebox_nodes_certificate_min_remaining_seconds", "Smallest node certificate remaining lifetime over non-revoked nodes as of the last snapshot; negative when one has expired, NaN when there is none or before the first snapshot.", func() float64 { return math.Float64frombits(m.certMinRemaining.Load()) }); err != nil {
		return nil, err
	}
	if m.hostStack, err = r.NewGauge(metrics.Opts{Name: "shapebox_nodes_host_stack", Help: "Non-revoked nodes by reported host-stack guard state (nodes that report none are not counted).", Labels: []string{"state"}, MaxSeries: len(machines.HostStackStates) + 1}); err != nil {
		return nil, err
	}
	if err = r.NewGaugeFunc("shapebox_release_security_epoch", "Security epoch compiled into this control plane (REL-05).", func() float64 { return float64(securityepoch.Current) }); err != nil {
		return nil, err
	}
	if m.securityFloor, err = gauge("shapebox_release_security_floor", "The control plane's release security floor as of the last snapshot (REL-05)."); err != nil {
		return nil, err
	}
	if m.nodesSecurity, err = r.NewGauge(metrics.Opts{Name: "shapebox_nodes_security_epoch", Help: "Non-revoked nodes by reported security epoch against the control plane's floor (unknown: no or unreadable report).", Labels: []string{"state"}, MaxSeries: len(machines.SecurityEpochStates)}); err != nil {
		return nil, err
	}
	if m.nodesBelowFloor, err = gauge("shapebox_nodes_below_security_floor", "Non-revoked nodes below the control plane's security floor, counting an unknown epoch as 0 (REL-05, report only)."); err != nil {
		return nil, err
	}
	if m.resumeFailures, err = r.NewGauge(metrics.Opts{Name: "shapebox_checkpoint_resume_failures_recent", Help: "Typed checkpoint resume failure causes recorded within the last hour, by cause class.", Labels: []string{"class"}, MaxSeries: len(machines.ResumeFailureClasses) + 1}); err != nil {
		return nil, err
	}
	if m.retirementsPending, err = gauge("shapebox_checkpoint_resume_retirements_pending", "Admitted checkpoint resume retirements not yet settled (neither completed nor refused)."); err != nil {
		return nil, err
	}
	if m.retirementOldest, err = gauge("shapebox_checkpoint_resume_retirement_oldest_pending_age_seconds", "Age of the oldest admitted checkpoint resume retirement not yet settled; 0 when none."); err != nil {
		return nil, err
	}
	if m.suspendingOldest, err = gauge("shapebox_checkpoint_suspending_oldest_age_seconds", "Age of the oldest checkpoint still suspending, from its admission; 0 when none (CKP-105)."); err != nil {
		return nil, err
	}
	if m.suspendFailures, err = gauge("shapebox_checkpoint_suspend_failures_recorded", "Suspending checkpoints with a recorded typed suspend failure: the suspend can no longer succeed and stays held (CKP-105)."); err != nil {
		return nil, err
	}
	if m.revokedHolds, err = r.NewGauge(metrics.Opts{Name: "shapebox_storage_holds_revoked_node", Help: "Unreleased checkpoint holds on revoked nodes, by kind; no node receipt can release them.", Labels: []string{"kind"}, MaxSeries: len(machines.RevokedNodeHoldKinds)}); err != nil {
		return nil, err
	}
	if m.revokedHoldDisk, err = r.NewGauge(metrics.Opts{Name: "shapebox_storage_holds_revoked_node_disk_mib", Help: "Disk MiB of unreleased checkpoint holds on revoked nodes, by kind.", Labels: []string{"kind"}, MaxSeries: len(machines.RevokedNodeHoldKinds)}); err != nil {
		return nil, err
	}
	if m.databaseReadOnly, err = gauge("shapebox_database_read_only", "1 when the last snapshot found PostgreSQL in recovery or defaulting transactions to read-only (every mutation fails), else 0; 0 before the first snapshot."); err != nil {
		return nil, err
	}
	if m.tableBytes, err = r.NewGauge(metrics.Opts{Name: "shapebox_database_table_bytes", Help: "Total size of a monitored table, with indexes and TOAST (pg_total_relation_size), as of the last snapshot.", Labels: []string{"table"}, MaxSeries: len(machines.RetentionTables) + 1}); err != nil {
		return nil, err
	}
	if m.tableRows, err = r.NewGauge(metrics.Opts{Name: "shapebox_database_table_rows_estimated", Help: "Planner row estimate (pg_class.reltuples) of a monitored table; absent before its first ANALYZE.", Labels: []string{"table"}, MaxSeries: len(machines.RetentionTables) + 1}); err != nil {
		return nil, err
	}
	if m.tableStatsAge, err = r.NewGauge(metrics.Opts{Name: "shapebox_database_table_stats_age_seconds", Help: "Seconds since the last ANALYZE or autoanalyze of a monitored table, the age of its row estimate; absent when never analyzed.", Labels: []string{"table"}, MaxSeries: len(machines.RetentionTables) + 1}); err != nil {
		return nil, err
	}
	// A gauge function, because Gauge.Set ignores NaN: NaN (unset) makes the
	// comparison in ShapeboxOutboxTableLarge yield nothing.
	m.outboxAlertBytes.Store(math.Float64bits(math.NaN()))
	if err = r.NewGaugeFunc("shapebox_outbox_alert_table_bytes", "Configured outbox_alert_table_bytes threshold for ShapeboxOutboxTableLarge; NaN when unset, so the alert is off.", func() float64 { return math.Float64frombits(m.outboxAlertBytes.Load()) }); err != nil {
		return nil, err
	}
	if m.authority, err = registerAuthorityMetrics(r, time.Now); err != nil {
		return nil, err
	}
	if m.previewCert, err = registerPreviewCertMetrics(r, time.Now); err != nil {
		return nil, err
	}
	if m.snapshotTimestamp, err = gauge("shapebox_observability_snapshot_timestamp_seconds", "Unix time of the last successful PostgreSQL aggregate snapshot; 0 before the first."); err != nil {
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
	states := func(g *metrics.GaugeVec, counts []machines.StateCount) {
		samples := make([]metrics.Sample, 0, len(counts))
		for _, c := range counts {
			samples = append(samples, metrics.Sample{Labels: []string{c.State}, Value: float64(c.Count)})
		}
		g.Replace(samples)
	}
	states(m.machineStates, s.Machines)
	states(m.checkpointStates, s.Checkpoints)
	states(m.snapshotStates, s.Snapshots)
	states(m.sessions, s.Sessions)
	states(m.strandedTombs, s.PublicationTombstonesStranded)
	states(m.refusedCancels, s.PublicationCancellationsRefused)
	states(m.restoreTerminal, s.PublicationRestoreTerminalFailuresRecent)
	m.restoreUnreleased.Set(float64(s.PublicationRestoreTerminalUnreleased))
	m.restoreUnreleasedOldest.Set(s.PublicationRestoreTerminalUnreleasedOldestSeconds)
	holds := make([]metrics.Sample, 0, len(s.Holds))
	disk := make([]metrics.Sample, 0, len(s.Holds))
	for _, h := range s.Holds {
		holds = append(holds, metrics.Sample{Labels: []string{h.Kind}, Value: float64(h.Count)})
		disk = append(disk, metrics.Sample{Labels: []string{h.Kind}, Value: float64(h.DiskMiB)})
	}
	m.holds.Replace(holds)
	m.holdDisk.Replace(disk)
	m.rotationDue.Set(float64(s.PublicationCredentialRotationDue))
	m.heartbeatStale.Set(float64(s.NodesHeartbeatStale))
	minRemaining := math.NaN()
	if s.NodesCertificateMinRemainingSeconds != nil {
		minRemaining = *s.NodesCertificateMinRemainingSeconds
	}
	m.certMinRemaining.Store(math.Float64bits(minRemaining))
	states(m.hostStack, s.NodesHostStack)
	m.securityFloor.Set(float64(s.ReleaseSecurityFloor))
	states(m.nodesSecurity, s.NodesSecurityEpoch)
	m.nodesBelowFloor.Set(float64(s.NodesBelowSecurityFloor()))
	states(m.resumeFailures, s.CheckpointResumeFailuresRecent)
	m.retirementsPending.Set(float64(s.CheckpointResumeRetirementsPending))
	m.retirementOldest.Set(s.CheckpointResumeRetirementOldestPendingSeconds)
	m.suspendingOldest.Set(s.CheckpointSuspendingOldestSeconds)
	m.suspendFailures.Set(float64(s.CheckpointSuspendFailuresRecorded))
	revoked := make([]metrics.Sample, 0, len(s.HoldsRevokedNode))
	revokedDisk := make([]metrics.Sample, 0, len(s.HoldsRevokedNode))
	for _, h := range s.HoldsRevokedNode {
		revoked = append(revoked, metrics.Sample{Labels: []string{h.Kind}, Value: float64(h.Count)})
		revokedDisk = append(revokedDisk, metrics.Sample{Labels: []string{h.Kind}, Value: float64(h.DiskMiB)})
	}
	m.revokedHolds.Replace(revoked)
	m.revokedHoldDisk.Replace(revokedDisk)
	readOnly := 0.0
	if s.DatabaseReadOnly {
		readOnly = 1
	}
	m.databaseReadOnly.Set(readOnly)
	bytes := make([]metrics.Sample, 0, len(s.Tables))
	rows := make([]metrics.Sample, 0, len(s.Tables))
	ages := make([]metrics.Sample, 0, len(s.Tables))
	for _, tb := range s.Tables {
		bytes = append(bytes, metrics.Sample{Labels: []string{tb.Table}, Value: float64(tb.Bytes)})
		if tb.RowsEstimated != nil {
			rows = append(rows, metrics.Sample{Labels: []string{tb.Table}, Value: *tb.RowsEstimated})
		}
		if tb.StatsAgeSeconds != nil {
			ages = append(ages, metrics.Sample{Labels: []string{tb.Table}, Value: *tb.StatsAgeSeconds})
		}
	}
	m.tableBytes.Replace(bytes)
	m.tableRows.Replace(rows)
	m.tableStatsAge.Replace(ages)
	m.snapshotTimestamp.Set(float64(now.Unix()))
}

// setOutboxAlertTableBytes exports the opt-in outbox_alert_table_bytes
// threshold; zero (unset) exports NaN, which never compares true.
func (m *controlPlaneMetrics) setOutboxAlertTableBytes(v int64) {
	if m == nil {
		return
	}
	threshold := math.NaN()
	if v > 0 {
		threshold = float64(v)
	}
	m.outboxAlertBytes.Store(math.Float64bits(threshold))
}

// observeSteps reads newly settled operation transitions in bounded batches.
// It never logs driver errors and keeps its cursor on failure.
func (m *controlPlaneMetrics) observeSteps(ctx context.Context, source observabilitySource) error {
	m.stepMu.Lock()
	defer m.stepMu.Unlock()
	samples, next, err := source.OperationStepSamples(ctx, m.stepCursor, stepSampleBatch)
	if err != nil {
		return err
	}
	m.stepCursor = next
	for _, s := range samples {
		m.steps.With(s.Class, s.Step, s.Outcome).Observe(s.Seconds)
	}
	return nil
}

// refreshOnce never logs database errors: they may contain private values.
func (m *controlPlaneMetrics) refreshOnce(ctx context.Context, source observabilitySource) {
	start := time.Now()
	batch, cancel := context.WithTimeout(ctx, metricsSnapshotTimeout)
	snapshot, err := source.ObservabilitySnapshot(batch)
	if err == nil {
		// Apply the aggregate snapshot even when step sampling fails, so a
		// step-query problem cannot freeze every state gauge.
		m.apply(snapshot, time.Now())
		err = m.observeSteps(batch, source)
	}
	cancel()
	failed := err != nil && ctx.Err() == nil
	m.observeLoop("metrics_snapshot", start, failed)
	if failed {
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
