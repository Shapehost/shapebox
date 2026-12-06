package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/machines"
)

func TestRouteClassIsClosedAndIdentifierFree(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"
	cases := []struct {
		method, path, upgrade, want string
	}{
		{"GET", "/healthz", "", "health"},
		{"GET", "/", "", "static"},
		{"GET", "/app.js", "", "static"},
		{"GET", "/assets/x.css", "", "static"},
		{"POST", "/v1/login", "", "auth"},
		{"GET", "/v1/session", "", "auth"},
		{"GET", "/v1/oidc/callback", "", "auth"},
		{"POST", "/v1/account/password", "", "auth"},
		{"POST", "/v1/nodes/heartbeat", "", "node"},
		{"POST", "/v1/nodes/commands/next", "", "node"},
		{"POST", "/v1/node-enrollments/redeem", "", "node"},
		{"GET", "/v1/nodes", "", "admin"},
		{"POST", "/v1/admin/nodes/" + id, "", "admin"},
		{"POST", "/v1/node-capacities", "", "admin"},
		{"POST", "/v1/machine-templates", "", "admin"},
		{"GET", "/v1/projects", "", "project"},
		{"GET", "/v1/projects/p/machines/" + id, "", "project"},
		{"GET", "/v1/projects/p/operations/" + id + "/events", "", "events"},
		{"GET", "/v1/projects/p/machines/" + id + "/terminal", "websocket", "websocket"},
		{"GET", "/v1/nodes/terminal-relay", "WebSocket", "websocket"},
		{"POST", "/unknown", "", "other"},
		{"DELETE", "/v1/unknown", "", "other"},
	}
	allowed := map[string]bool{"other": true}
	for _, c := range routeClasses {
		allowed[c] = true
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, c.path, nil)
		if c.upgrade != "" {
			r.Header.Set("Upgrade", c.upgrade)
		}
		got := routeClass(r)
		if got != c.want || !allowed[got] {
			t.Fatalf("%s %s => %q want %q", c.method, c.path, got, c.want)
		}
	}
}

type fakeSource struct {
	counts  machines.ObservabilityCounts
	err     error
	steps   []machines.StepSample
	stepErr error
}

func (f fakeSource) ObservabilitySnapshot(context.Context) (machines.ObservabilityCounts, error) {
	return f.counts, f.err
}

func (f fakeSource) OperationStepSamples(_ context.Context, c machines.StepCursor, _ int) ([]machines.StepSample, machines.StepCursor, error) {
	if f.stepErr != nil {
		return nil, c, f.stepErr
	}
	return f.steps, machines.StepCursor{At: time.Unix(1, 0)}, nil
}

func scrape(t *testing.T, m *controlPlaneMetrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.registry.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	return rec.Body.String()
}

func TestStepSamplingFailureKeepsSnapshot(t *testing.T) {
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	m.refreshOnce(context.Background(), fakeSource{counts: machines.ObservabilityCounts{OutboxPending: 9}, stepErr: errors.New("dial postgres://user:SECRET@db failed")})
	out := scrape(t, m)
	if !strings.Contains(out, `agents_cloud_outbox_pending_events 9`) || !strings.Contains(out, `agents_cloud_background_loop_failures_total{loop="metrics_snapshot"} 1`) || strings.Contains(out, "SECRET") {
		t.Fatalf("step failure must count as a loop failure without discarding the snapshot:\n%s", out)
	}
}

func TestControlPlaneMetricsSnapshotAndLoops(t *testing.T) {
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	out := scrape(t, m)
	for _, loop := range backgroundLoops {
		if !strings.Contains(out, `agents_cloud_background_loop_failures_total{loop="`+loop+`"} 0`) {
			t.Fatalf("loop %s not pre-registered:\n%s", loop, out)
		}
	}
	if !strings.Contains(out, `agents_cloud_build_info{component="control-plane",`) {
		t.Fatal("build info missing")
	}
	m.refreshOnce(context.Background(), fakeSource{err: errors.New("dial postgres://user:SECRET@db failed")})
	out = scrape(t, m)
	if !strings.Contains(out, `agents_cloud_background_loop_failures_total{loop="metrics_snapshot"} 1`) || strings.Contains(out, "SECRET") {
		t.Fatalf("failure not counted or leaked:\n%s", out)
	}
	if !strings.Contains(out, "agents_cloud_observability_snapshot_timestamp_seconds 0") {
		t.Fatal("timestamp must stay zero before first success")
	}
	// Before a snapshot the certificate gauge is unknown, never 0 (which an
	// expiry alert would read as an expired certificate).
	if !strings.Contains(out, "agents_cloud_nodes_certificate_min_remaining_seconds NaN\n") || !strings.Contains(out, "agents_cloud_nodes_heartbeat_stale 0\n") {
		t.Fatalf("alerting gauges before the first snapshot:\n%s", out)
	}
	certRemaining := -30.5
	m.refreshOnce(context.Background(), fakeSource{counts: machines.ObservabilityCounts{
		Operations:  []machines.OperationCount{{Type: "machine.create", Status: "pending", Count: 3}, {Type: "other", Status: "failed", Count: 1}},
		Nodes:       []machines.NodeStateCount{{State: "Ready", Count: 2}, {State: "Validating", Count: 1}, {State: "Revoked", Count: 0}},
		Allocatable: machines.Resources{VCPUs: 64, MemoryMiB: 262144, DiskMiB: 1048576}, Reserved: machines.Resources{VCPUs: 8, MemoryMiB: 6144, DiskMiB: 4096},
		ReservedMachines: 4, MaintenanceNodes: 1, OutboxPending: 7, OutboxOldestPendingSeconds: 12.5,
		Machines:    []machines.StateCount{{State: "running", Count: 5}},
		Checkpoints: []machines.StateCount{{State: "suspended", Count: 2}},
		Snapshots:   []machines.StateCount{{State: "ready", Count: 3}},
		Holds:       []machines.HoldCount{{Kind: "checkpoint", Count: 2, DiskMiB: 2048}},
		Sessions:    []machines.StateCount{{State: "desktop", Count: 1}},
		// Alerting-minimum aggregates (OPS-04).
		NodesHeartbeatStale:                            1,
		NodesCertificateMinRemainingSeconds:            &certRemaining,
		NodesHostStack:                                 []machines.StateCount{{State: "sanctioned", Count: 1}, {State: "changed", Count: 1}},
		CheckpointResumeFailuresRecent:                 []machines.StateCount{{State: "busy", Count: 2}},
		CheckpointResumeRetirementsPending:             1,
		CheckpointResumeRetirementOldestPendingSeconds: 4000,
		HoldsRevokedNode:                               []machines.HoldCount{{Kind: "checkpoint", Count: 1, DiskMiB: 512}, {Kind: "resume_copy", Count: 0}},
		PublicationCredentialRotationDue:               3,
	}, steps: []machines.StepSample{{Class: "create", Step: "queue", Outcome: "running", Seconds: 0.2}, {Class: "create", Step: "total", Outcome: "succeeded", Seconds: 42}}})
	out = scrape(t, m)
	for _, want := range []string{
		`agents_cloud_operations{type="machine.create",status="pending"} 3`,
		`agents_cloud_operations{type="other",status="failed"} 1`,
		`agents_cloud_nodes{state="Ready"} 2`,
		`agents_cloud_nodes{state="Revoked"} 0`,
		`agents_cloud_capacity_allocatable{resource="memory_mib"} 262144`,
		`agents_cloud_capacity_reserved{resource="vcpu"} 8`,
		`agents_cloud_capacity_reserved_machines 4`,
		`agents_cloud_nodes_maintenance 1`,
		`agents_cloud_outbox_pending_events 7`,
		`agents_cloud_outbox_oldest_pending_age_seconds 12.5`,
		`agents_cloud_background_loop_duration_seconds_count{loop="metrics_snapshot"} 2`,
		`agents_cloud_machines{state="running"} 5`,
		`agents_cloud_checkpoints{state="suspended"} 2`,
		`agents_cloud_snapshots{state="ready"} 3`,
		`agents_cloud_storage_holds{kind="checkpoint"} 2`,
		`agents_cloud_storage_holds_disk_mib{kind="checkpoint"} 2048`,
		`agents_cloud_sessions_active{kind="desktop"} 1`,
		`agents_cloud_operation_step_duration_seconds_count{op_class="create",step="queue",outcome="running"} 1`,
		`agents_cloud_operation_step_duration_seconds_bucket{op_class="create",step="total",outcome="succeeded",le="60"} 1`,
		`agents_cloud_operation_step_duration_seconds_bucket{op_class="create",step="total",outcome="succeeded",le="30"} 0`,
		`agents_cloud_nodes_heartbeat_stale 1`,
		`agents_cloud_publication_credential_rotation_due 3`,
		`agents_cloud_nodes_certificate_min_remaining_seconds -30.5`,
		`agents_cloud_nodes_host_stack{state="changed"} 1`,
		`agents_cloud_checkpoint_resume_failures_recent{class="busy"} 2`,
		`agents_cloud_checkpoint_resume_retirements_pending 1`,
		`agents_cloud_checkpoint_resume_retirement_oldest_pending_age_seconds 4000`,
		`agents_cloud_storage_holds_revoked_node{kind="checkpoint"} 1`,
		`agents_cloud_storage_holds_revoked_node_disk_mib{kind="checkpoint"} 512`,
		`agents_cloud_storage_holds_revoked_node{kind="resume_copy"} 0`,
		`agents_cloud_go_goroutines `,
		`agents_cloud_process_open_fds `,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "agents_cloud_observability_snapshot_timestamp_seconds 0\n") {
		t.Fatal("timestamp not set after success")
	}
	// A later snapshot replaces, rather than accumulates, operation series.
	m.apply(machines.ObservabilityCounts{Operations: []machines.OperationCount{{Type: "machine.stop", Status: "running", Count: 1}}}, time.Now())
	out = scrape(t, m)
	if strings.Contains(out, `type="machine.create"`) || !strings.Contains(out, `agents_cloud_operations{type="machine.stop",status="running"} 1`) {
		t.Fatalf("stale operation series retained:\n%s", out)
	}
	// A snapshot without non-revoked nodes makes the certificate gauge
	// unknown again and drops the replaced families.
	if !strings.Contains(out, "agents_cloud_nodes_certificate_min_remaining_seconds NaN\n") || strings.Contains(out, `agents_cloud_nodes_host_stack{`) || strings.Contains(out, `agents_cloud_storage_holds_revoked_node{`) {
		t.Fatalf("alerting gauges not replaced:\n%s", out)
	}
	var nilMetrics *controlPlaneMetrics
	nilMetrics.observeLoop("idle_reconcile", time.Now(), true)
}

func TestControlPlaneHTTPMetricsNeverRecordPathsOrCookies(t *testing.T) {
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	h := m.http.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/session" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	secretID := "feedfacefeedfacefeedfacefeedface"
	for _, p := range []string{"/v1/session", "/v1/projects/tenant-acme/machines/" + secretID, "/v1/nodes/heartbeat"} {
		r := httptest.NewRequest(http.MethodGet, p, nil)
		r.AddCookie(&http.Cookie{Name: "__Host-agents-cloud", Value: "SESSION-TOKEN-VALUE"})
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	out := scrape(t, m)
	for _, leaked := range []string{secretID, "tenant-acme", "SESSION-TOKEN-VALUE", "/v1/"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("leaked %q:\n%s", leaked, out)
		}
	}
	for _, want := range []string{
		`agents_cloud_http_requests_total{route_class="auth",status_class="4xx"} 1`,
		`agents_cloud_http_requests_total{route_class="project",status_class="2xx"} 1`,
		`agents_cloud_http_requests_total{route_class="node",status_class="2xx"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
}

// The registry cap bounds the worst case even when every enum is exhausted.
func TestControlPlaneSeriesWithinCap(t *testing.T) {
	m, err := newControlPlaneMetrics()
	if err != nil {
		t.Fatal(err)
	}
	var ops []machines.OperationCount
	for _, typ := range append(append([]string(nil), machines.OperationTypes...), "admin", "other") {
		for _, st := range append(append([]string(nil), machines.OperationStatuses...), "other") {
			ops = append(ops, machines.OperationCount{Type: typ, Status: st, Count: 1})
		}
	}
	var holds []machines.HoldCount
	for _, k := range machines.HoldKinds {
		holds = append(holds, machines.HoldCount{Kind: k, Count: 1, DiskMiB: 1})
	}
	states := func(values []string) (out []machines.StateCount) {
		for _, v := range append(append([]string(nil), values...), "other") {
			out = append(out, machines.StateCount{State: v, Count: 1})
		}
		return out
	}
	var revoked []machines.HoldCount
	for _, k := range machines.RevokedNodeHoldKinds {
		revoked = append(revoked, machines.HoldCount{Kind: k, Count: 1, DiskMiB: 1})
	}
	var tables []machines.TableSize
	for _, name := range append(append([]string(nil), machines.RetentionTables...), "other") {
		v := 1.0
		tables = append(tables, machines.TableSize{Table: name, Bytes: 1, RowsEstimated: &v, StatsAgeSeconds: &v})
	}
	m.apply(machines.ObservabilityCounts{Operations: ops, Holds: holds, Tables: tables, Machines: states(machines.MachineStates), Checkpoints: states(machines.CheckpointStates), Snapshots: states(machines.SnapshotStates), Sessions: states(machines.SessionKinds),
		NodesHostStack: states(machines.HostStackStates), CheckpointResumeFailuresRecent: states(machines.ResumeFailureClasses), HoldsRevokedNode: revoked,
		PublicationTombstonesStranded: states(machines.PublicationStrandedReasons), PublicationCancellationsRefused: states(machines.PublicationCancellationRefusalReasons),
		PublicationRestoreTerminalFailuresRecent: states(machines.PublicationRestoreTerminalClasses)}, time.Now())
	var steps []machines.StepSample
	for _, c := range machines.OperationClasses {
		for _, st := range []string{"queue", "progress"} {
			steps = append(steps, machines.StepSample{Class: c, Step: st, Outcome: "running", Seconds: 1})
		}
		for _, st := range []string{"execute", "direct", "total"} {
			for _, o := range []string{"succeeded", "failed", "canceled"} {
				steps = append(steps, machines.StepSample{Class: c, Step: st, Outcome: o, Seconds: 1})
			}
		}
	}
	if err := m.observeSteps(context.Background(), fakeSource{steps: steps}); err != nil {
		t.Fatal(err)
	}
	h := m.http.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for _, c := range []string{"/healthz", "/", "/v1/login", "/v1/nodes/x", "/v1/admin", "/v1/projects", "/v1/projects/a/operations/b/events", "/x"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, c, nil))
	}
	if m.registry.Refused() != 0 || m.registry.Series() > controlPlaneSeriesCap {
		t.Fatalf("refused=%d series=%d", m.registry.Refused(), m.registry.Series())
	}
	var b bytes.Buffer
	m.registry.WriteTo(&b)
	if strings.Count(b.String(), "agents_cloud_operations{") != len(ops) {
		t.Fatal("operation series truncated")
	}
}
