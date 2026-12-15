package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/metrics"
	"github.com/shapehost/shapebox/internal/telemetry"
)

// Helper calls are a closed enumeration of the privileged helper operations
// the node agent times. Keep the two serialized heartbeat observations
// separate from smoke. Reconciliation lookups and probes stay excluded.
var helperCalls = []string{
	"runtime_start", "runtime_stop", "runtime_delete", "snapshot",
	"checkpoint_suspend", "checkpoint_resume", "checkpoint_collect", "checkpoint_cleanup",
	"publication_export_begin", "publication_export_release", "publication_restore_begin", "publication_restore_seal",
	"exec", "exec_job", "file", "heartbeat_preflight", "heartbeat_generation", "qualification_smoke",
}

var callOutcomes = []string{"success", "failure", "canceled"}

// Readiness paths and stages derived from helper receipts. helper_admission
// is node call start → helper-recorded start; boot_to_ready (start) and
// restore_to_running (resume) are helper-recorded start → receipt; total is
// the whole call. Replayed receipts (helper start before the call) are not
// observed.
var (
	readinessPaths  = []string{"start", "resume"}
	readinessStages = []string{"helper_admission", "boot_to_ready", "restore_to_running", "total"}
)

// VMM exit outcomes mirror hostruntime.ShutdownEvidence.Outcome.
var vmmExitOutcomes = []string{"guest_shutdown_observed", "forced_termination", "unconfirmed_exit", "canceled", "verified", "other"}

var artifactKinds = []string{"snapshot", "checkpoint"}

var relayKinds = []string{"terminal", "desktop", "preview", "file_stream"}

// readinessBuckets cover sub-second admission through multi-minute boots.
var readinessBuckets = []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 3, 5, 7.5, 10, 15, 20, 30, 45, 60, 90, 120, 180}

// helperBuckets cover fast replies through hour-long publication steps.
var helperBuckets = []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 30, 60, 120, 300, 600, 1800, 3600}

// seenSet dedupes replayed receipts (stop/delete/snapshot replays return the
// same receipt) so counters reflect distinct events. It is bounded: the
// oldest key is evicted first, so a very old replay can be counted twice.
type seenSet struct {
	mu    sync.Mutex
	keys  map[string]struct{}
	order []string
	limit int
}

func newSeenSet(limit int) *seenSet { return &seenSet{keys: map[string]struct{}{}, limit: limit} }

// first reports whether key was not seen before, recording it.
func (s *seenSet) first(key string) bool {
	if key == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.keys[key]; ok {
		return false
	}
	if len(s.order) >= s.limit {
		delete(s.keys, s.order[0])
		s.order = s.order[1:]
	}
	s.keys[key] = struct{}{}
	s.order = append(s.order, key)
	return true
}

func outcomeOf(ctx context.Context, err error) string {
	switch {
	case err == nil:
		return "success"
	case ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	}
	return "failure"
}

func boundedLabel(v string, allowed []string) string {
	for _, a := range allowed {
		if a == v {
			return v
		}
	}
	return "other"
}

// helperCall times one helper call, records it and logs one correlated
// event. The call gets its own span, so the helper's records name the event's
// span_id as their parent_span_id. Error text is never logged: helper client
// errors are fixed strings, but the event stays bounded regardless.
func helperCall[T any](m *nodeMetrics, ctx context.Context, call string, c telemetry.Correlation, fn func(context.Context) (T, error)) (T, time.Time, time.Duration, error) {
	ctx = telemetry.With(ctx, c)
	ctx = telemetry.StartSpan(ctx, telemetry.Operation(ctx))
	start := time.Now()
	v, err := fn(ctx)
	d := time.Since(start)
	outcome := outcomeOf(ctx, err)
	m.observeHelperCall(call, outcome, d)
	telemetry.Event(ctx, "helper_call", "call", call, "outcome", outcome, "duration_ms", d.Milliseconds())
	return v, start, d, err
}

func (m *nodeMetrics) observeHelperCall(call, outcome string, d time.Duration) {
	if m == nil {
		return
	}
	m.helperCalls.With(boundedLabel(call, helperCalls), outcome).Observe(d.Seconds())
}

// observeReadiness records readiness stages for a fresh launch.
func (m *nodeMetrics) observeReadiness(path string, callStart time.Time, d time.Duration, helperStart, ready time.Time) {
	if m == nil || helperStart.IsZero() || helperStart.Before(callStart) {
		return
	}
	end := callStart.Add(d)
	if ready.IsZero() || ready.After(end) {
		ready = end
	}
	admission := helperStart.Sub(callStart)
	if admission < 0 || admission > d {
		return
	}
	stage := "boot_to_ready"
	if path == "resume" {
		stage = "restore_to_running"
	}
	m.readiness.With(path, "helper_admission").Observe(admission.Seconds())
	m.readiness.With(path, stage).Observe(ready.Sub(helperStart).Seconds())
	m.readiness.With(path, "total").Observe(d.Seconds())
}

// observeStart handles a runtime_start receipt.
func (m *nodeMetrics) observeStart(callStart time.Time, d time.Duration, s hostruntime.PersistentStatus) {
	if m == nil || !s.Evidence.GuestReady || s.State != "running" {
		return
	}
	m.observeReadiness("start", callStart, d, s.StartedAt, time.Time{})
}

// observeResume handles a checkpoint resume receipt.
func (m *nodeMetrics) observeResume(callStart time.Time, d time.Duration, r hostruntime.ResumeResult) {
	if m == nil || r.Status.State != "running" {
		return
	}
	m.observeReadiness("resume", callStart, d, r.Status.StartedAt, r.CompletedAt)
}

var classifiedExitLabels = []string{
	hostruntime.VMMExitOOMOwnLimit, hostruntime.VMMExitOOMAncestor,
	hostruntime.VMMExitRequested, hostruntime.VMMExitSignaled,
	hostruntime.VMMExitExited, hostruntime.VMMExitUnknown,
}

func (m *nodeMetrics) observeClassifiedExit(class string) {
	if m != nil && hostruntime.ValidVMMExitClass(class) {
		m.classifiedExits.With(class).Inc()
	}
}

// observeExit counts one VMM exit per distinct stop receipt.
func (m *nodeMetrics) observeExit(s hostruntime.PersistentStatus) {
	if m == nil || s.Shutdown == nil || !s.Shutdown.ProcessExited {
		return
	}
	if !m.seen.first("exit:" + s.OperationID + ":" + s.Shutdown.StopOperationID) {
		return
	}
	m.vmmExits.With(boundedLabel(s.Shutdown.Outcome, vmmExitOutcomes)).Inc()
}

// observeArtifact counts logical artifact bytes once per operation.
func (m *nodeMetrics) observeArtifact(kind, operation string, bytes int64) {
	if m == nil || bytes <= 0 || !m.seen.first("artifact:"+kind+":"+operation) {
		return
	}
	m.artifactBytes.With(kind).Add(float64(bytes))
	m.artifacts.With(kind).Inc()
}

// relay is the nodeclient.RelayObserver installed when metrics are enabled.
func (m *nodeMetrics) relay(kind string, delta int) {
	if m == nil {
		return
	}
	m.relays.With(boundedLabel(kind, relayKinds)).Add(float64(delta))
}

func registerNodeTelemetry(r *metrics.Registry, m *nodeMetrics) error {
	var err error
	if m.helperCalls, err = r.NewHistogram(metrics.Opts{Name: "shapebox_node_helper_call_duration_seconds", Help: "Privileged helper call latency by bounded call and outcome.", Labels: []string{"call", "outcome"}, MaxSeries: (len(helperCalls) + 1) * len(callOutcomes)}, helperBuckets); err != nil {
		return err
	}
	// Exported at 0 from start: ShapeboxNodeCheckpointResumeFailed uses
	// increase() on this count, which never sees the first failure of a
	// series that is created by that failure (OPS-04).
	m.helperCalls.With("checkpoint_resume", "failure")
	if m.readiness, err = r.NewHistogram(metrics.Opts{Name: "shapebox_node_vm_readiness_seconds", Help: "VM readiness stage timings from fresh helper start and resume receipts.", Labels: []string{"path", "stage"}, MaxSeries: len(readinessPaths) * len(readinessStages)}, readinessBuckets); err != nil {
		return err
	}
	if m.vmmExits, err = r.NewCounter(metrics.Opts{Name: "shapebox_node_vmm_exits_total", Help: "Distinct VMM process exits reported by helper stop receipts, by shutdown outcome.", Labels: []string{"outcome"}, MaxSeries: len(vmmExitOutcomes)}); err != nil {
		return err
	}
	for _, o := range vmmExitOutcomes {
		m.vmmExits.With(o).Add(0)
	}
	if m.classifiedExits, err = r.NewCounter(metrics.Opts{Name: "shapebox_node_vmm_exit_observations_total", Help: "Classified VMM exits observed on helper lookup, excluding report retries.", Labels: []string{"class"}, MaxSeries: len(classifiedExitLabels)}); err != nil {
		return err
	}
	for _, class := range classifiedExitLabels {
		m.classifiedExits.With(class).Add(0)
	}
	if m.artifactBytes, err = r.NewCounter(metrics.Opts{Name: "shapebox_node_artifact_bytes_total", Help: "Logical bytes of snapshots and checkpoints produced on this node.", Labels: []string{"kind"}, MaxSeries: len(artifactKinds)}); err != nil {
		return err
	}
	if m.artifacts, err = r.NewCounter(metrics.Opts{Name: "shapebox_node_artifacts_total", Help: "Snapshots and checkpoints produced on this node.", Labels: []string{"kind"}, MaxSeries: len(artifactKinds)}); err != nil {
		return err
	}
	for _, k := range artifactKinds {
		m.artifactBytes.With(k).Add(0)
		m.artifacts.With(k).Add(0)
	}
	if m.relays, err = r.NewGauge(metrics.Opts{Name: "shapebox_node_relay_tunnels", Help: "Established node relay control tunnels by relay kind.", Labels: []string{"relay"}, MaxSeries: len(relayKinds) + 1}); err != nil {
		return err
	}
	for _, k := range relayKinds {
		m.relays.With(k).Set(0)
	}
	fs := func(name, help string) (*metrics.GaugeVec, error) {
		return r.NewGauge(metrics.Opts{Name: name, Help: help, Labels: []string{"volume"}, MaxSeries: len(filesystemVolumes) + 1})
	}
	if m.fsReadable, err = fs("shapebox_node_filesystem_readable", "Whether the last filesystem capacity read succeeded (1) or failed (0)."); err != nil {
		return err
	}
	if m.fsFree, err = fs("shapebox_node_filesystem_free_bytes", "Bytes available to unprivileged writers on a monitored node filesystem."); err != nil {
		return err
	}
	if m.fsSize, err = fs("shapebox_node_filesystem_size_bytes", "Total size of a monitored node filesystem."); err != nil {
		return err
	}
	if m.fsInodes, err = fs("shapebox_node_filesystem_free_inodes", "Free inodes on a monitored node filesystem."); err != nil {
		return err
	}
	if err = registerHelperMetrics(r, m); err != nil {
		return err
	}
	return registerCgroupMetrics(r, m)
}

// commandCorrelation extracts the opaque identifiers of a durable assignment.
func commandCorrelation(c machines.Command) telemetry.Correlation {
	return telemetry.Correlation{Operation: c.OperationID, Machine: c.MachineID, Node: c.NodeID, Generation: c.Generation}
}
