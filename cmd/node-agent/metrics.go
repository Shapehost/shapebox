package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// Worker kinds are a closed enumeration; no machine, operation or node
// identifier is ever a label value.
var nodeWorkerKinds = []string{
	"publication", "publication_restore", "snapshot", "checkpoint", "resume_disposal", "exec", "exec_job", "file",
	"file_stream_relay", "preview_relay", "desktop_relay", "terminal_relay", "lifecycle_reconcile", "runtime_reconcile",
}

var heartbeatResults = []string{"success", "degraded", "failure"}

// The allow-probe retry series are closed enumerations too: the three allow
// stages (any other stage in a failed receipt counts as "invalid") and the
// two results.
var (
	allowRetryStages  = []string{"dns-allow", "http-allow", "tcp443-allow", "invalid"}
	allowRetryResults = []string{"accepted", "failed"}
)

const nodeSeriesCap = 512

type nodeMetrics struct {
	registry               *metrics.Registry
	heartbeats             *metrics.CounterVec
	heartbeatLatency       *metrics.Histogram
	allowRetries           *metrics.CounterVec
	workerErrors           *metrics.CounterVec
	publicationStorageFull *metrics.Counter
	inbox                  *metrics.GaugeVec
	journal                *metrics.GaugeVec
	bucket                 *metrics.GaugeVec
	notAfter               atomic.Int64 // unix seconds; 0 when unknown
	now                    func() time.Time

	helperCalls     *metrics.HistogramVec
	readiness       *metrics.HistogramVec
	vmmExits        *metrics.CounterVec
	classifiedExits *metrics.CounterVec
	artifactBytes   *metrics.CounterVec
	artifacts       *metrics.CounterVec
	relays          *metrics.GaugeVec
	fsFree          *metrics.GaugeVec
	fsSize          *metrics.GaugeVec
	fsInodes        *metrics.GaugeVec
	fsReadable      *metrics.GaugeVec
	cgroup          cgroupValues

	// Helper-side metrics (OPS-10, helper_metrics.go).
	helperProcess    helperProcessValues
	helperLaunch     helperLaunchState
	launchStages     *metrics.HistogramVec
	launchFailures   *metrics.CounterVec
	launches         *metrics.CounterVec
	relayBytes       *metrics.CounterVec
	relayConns       *metrics.GaugeVec
	relayByteHandles map[string][2]*metrics.Counter
	relayConnHandles map[string]*metrics.Gauge
	seen             *seenSet
	volumes          map[string]string // Bounded volume names to monitored paths (never labels).
}

func newNodeMetrics() (*nodeMetrics, error) {
	r := metrics.NewRegistry(nodeSeriesCap)
	m := &nodeMetrics{registry: r, now: time.Now, seen: newSeenSet(4096)}
	var err error
	if err = metrics.RegisterBuildInfo(r, "shapebox", "node-agent"); err != nil {
		return nil, err
	}
	if err = metrics.RegisterProcessMetrics(r, "shapebox"); err != nil {
		return nil, err
	}
	if err = registerNodeTelemetry(r, m); err != nil {
		return nil, err
	}
	if m.heartbeats, err = r.NewCounter(metrics.Opts{Name: "shapebox_node_heartbeats_total", Help: "Heartbeat attempts by result (degraded: accepted while qualification is unavailable).", Labels: []string{"result"}, MaxSeries: len(heartbeatResults)}); err != nil {
		return nil, err
	}
	for _, result := range heartbeatResults {
		m.heartbeats.With(result).Add(0)
	}
	latency, err := r.NewHistogram(metrics.Opts{Name: "shapebox_node_heartbeat_duration_seconds", Help: "Heartbeat round-trip latency, including failures."}, metrics.LatencyBuckets)
	if err != nil {
		return nil, err
	}
	m.heartbeatLatency = latency.With()
	if m.allowRetries, err = r.NewCounter(metrics.Opts{Name: "shapebox_node_qualification_allow_retries_total", Help: "Qualification receipts whose smoke retried one allow probe, by stage and result (accepted by the control plane, or retained as a clean failure).", Labels: []string{"stage", "result"}, MaxSeries: len(allowRetryStages) * len(allowRetryResults)}); err != nil {
		return nil, err
	}
	for _, stage := range allowRetryStages {
		for _, result := range allowRetryResults {
			m.allowRetries.With(stage, result).Add(0)
		}
	}
	if m.workerErrors, err = r.NewCounter(metrics.Opts{Name: "shapebox_node_worker_errors_total", Help: "Incomplete worker or reconciliation iterations by worker kind.", Labels: []string{"worker"}, MaxSeries: len(nodeWorkerKinds)}); err != nil {
		return nil, err
	}
	for _, kind := range nodeWorkerKinds {
		m.workerErrors.With(kind).Add(0)
	}
	full, err := r.NewCounter(metrics.Opts{Name: "shapebox_node_publication_storage_full_total", Help: "Failed publication worker passes with an explicit HTTP 507 write refusal and no verified readback."})
	if err != nil {
		return nil, err
	}
	m.publicationStorageFull = full.With()
	if m.inbox, err = r.NewGauge(metrics.Opts{Name: "shapebox_node_command_inbox_records", Help: "Durable command-inbox records by kind.", Labels: []string{"record"}, MaxSeries: 2}); err != nil {
		return nil, err
	}
	if m.journal, err = r.NewGauge(metrics.Opts{Name: "shapebox_node_publication_journal_records", Help: "Publication journal records (journal), and those whose retirement the control plane refused within the last hour (retire_refused), as of the last publication poll.", Labels: []string{"record"}, MaxSeries: 2}); err != nil {
		return nil, err
	}
	if m.bucket, err = r.NewGauge(metrics.Opts{Name: "shapebox_node_publication_bucket_protection", Help: "Publication destination bucket protection as last reported by the provider, by control (versioning, object_lock with a default retention rule): 1 enabled, 0 not enabled, -1 unknown (not readable). Exported only when publication_bucket_check or require_bucket_versioning is set.", Labels: []string{"control"}, MaxSeries: len(bucketControls)}); err != nil {
		return nil, err
	}
	if err = r.NewGaugeFunc("shapebox_node_certificate_expiry_seconds", "Seconds until the node certificate expires; negative when expired, NaN before the first read.", func() float64 {
		n := m.notAfter.Load()
		if n == 0 {
			return math.NaN()
		}
		return float64(n) - float64(m.now().UnixNano())/1e9
	}); err != nil {
		return nil, err
	}
	if err = r.NewGaugeFunc("shapebox_node_certificate_not_after_timestamp_seconds", "Unix time at which the node certificate expires; 0 before the first read.", func() float64 { return float64(m.notAfter.Load()) }); err != nil {
		return nil, err
	}
	return m, nil
}

// heartbeat records one attempt. Shutdown cancellation is not a failure.
func (m *nodeMetrics) heartbeat(ctx context.Context, start time.Time, err error) {
	if m == nil || (err != nil && ctx.Err() != nil) {
		return
	}
	result := "failure"
	switch {
	case err == nil:
		result = "success"
	case nodeclient.HeartbeatAccepted(err):
		result = "degraded"
	}
	m.heartbeats.With(result).Inc()
	m.heartbeatLatency.Observe(time.Since(start).Seconds())
}

// allowRetry counts one retried qualification receipt.
func (m *nodeMetrics) allowRetry(e nodeclient.QualificationAllowRetry) {
	if m == nil || (e.Result != "accepted" && e.Result != "failed") {
		return
	}
	stage := "invalid"
	for _, known := range allowRetryStages[:3] {
		if e.Stage == known {
			stage = known
		}
	}
	m.allowRetries.With(stage, e.Result).Inc()
}

func (m *nodeMetrics) workerError(kind string) {
	if m != nil {
		m.workerErrors.With(kind).Inc()
	}
}

// onWorkerError wraps a worker's existing diagnostic callback.
func (m *nodeMetrics) onWorkerError(kind string, report func()) func() {
	if m == nil {
		return report
	}
	return func() {
		m.workerError(kind)
		report()
	}
}

type nodeObservationSource interface {
	CertificateNotAfter() (time.Time, error)
	CommandInboxRecords() (int, int, error)
	PublicationJournalRecords() (int, int, bool)
}

// observe refreshes local values between loop iterations; failures keep the
// previous values rather than exporting misleading zeros.
func (m *nodeMetrics) observe(source nodeObservationSource) {
	if m == nil {
		return
	}
	if notAfter, err := source.CertificateNotAfter(); err == nil {
		m.notAfter.Store(notAfter.Unix())
	}
	if commands, receipts, err := source.CommandInboxRecords(); err == nil {
		m.inbox.Replace([]metrics.Sample{{Labels: []string{"command"}, Value: float64(commands)}, {Labels: []string{"receipt"}, Value: float64(receipts)}})
	}
	if records, refused, ok := source.PublicationJournalRecords(); ok {
		m.journal.Replace([]metrics.Sample{{Labels: []string{"journal"}, Value: float64(records)}, {Labels: []string{"retire_refused"}, Value: float64(refused)}})
	}
	m.observeFilesystems()
	m.observeCgroup()
}

// startNodeMetrics opens the loopback listener before any worker starts. The
// listener is non-critical: if it stops later, node work continues.
func startNodeMetrics(addr string, volumes map[string]string) (*nodeMetrics, func(), error) {
	m, err := newNodeMetrics()
	if err != nil {
		return nil, nil, errors.New("metrics initialization failed")
	}
	m.volumes = volumes
	m.observeFilesystems()
	m.observeCgroup()
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, errors.New("metrics listener initialization failed")
	}
	server := metrics.NewServer(m.registry)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if e := server.Serve(listener); e != nil && !errors.Is(e, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "Metrics listener stopped; node work continues")
		}
	}()
	return m, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(ctx) != nil {
			server.Close()
		}
		<-done
	}, nil
}
