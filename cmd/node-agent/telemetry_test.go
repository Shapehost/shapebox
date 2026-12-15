package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/telemetry"
)

func scrapeNode(t *testing.T, m *nodeMetrics) string {
	t.Helper()
	var b bytes.Buffer
	if _, err := m.registry.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestHelperCallTimesCorrelatesAndPropagates(t *testing.T) {
	var logs bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(prior)
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	op := "0123456789abcdef0123456789abcdef"
	cmd := machines.Command{OperationID: op, MachineID: "m-1", NodeID: "node-1", Generation: 2}
	var inner string
	_, _, _, err = helperCall(m, context.Background(), "runtime_start", commandCorrelation(cmd), func(ctx context.Context) (int, error) {
		inner = telemetry.Operation(ctx)
		return 1, nil
	})
	if err != nil || inner != op {
		t.Fatalf("operation not propagated to helper call: %q", inner)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	helperCall(m, ctx, "snapshot", telemetry.Correlation{}, func(context.Context) (int, error) { return 0, context.Canceled })
	helperCall(m, context.Background(), "exec", telemetry.Correlation{}, func(context.Context) (int, error) { return 0, errors.New("helper probe rejected /secret/path") })
	// A nil metrics handle still runs and logs the call.
	helperCall[int](nil, context.Background(), "file", telemetry.Correlation{}, func(context.Context) (int, error) { return 0, nil })
	out := scrapeNode(t, m)
	for _, want := range []string{
		`shapebox_node_helper_call_duration_seconds_count{call="runtime_start",outcome="success"} 1`,
		`shapebox_node_helper_call_duration_seconds_count{call="snapshot",outcome="canceled"} 1`,
		`shapebox_node_helper_call_duration_seconds_count{call="exec",outcome="failure"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	first := strings.SplitN(logs.String(), "\n", 2)[0]
	var ev map[string]any
	if err := json.Unmarshal([]byte(first), &ev); err != nil {
		t.Fatal(err)
	}
	if ev["msg"] != "helper_call" || ev["operation_id"] != op || ev["machine_id"] != "m-1" || ev["node_id"] != "node-1" || ev["generation"] != float64(2) || ev["call"] != "runtime_start" {
		t.Fatalf("unexpected event %v", ev)
	}
	if strings.Contains(logs.String(), "/secret/path") || strings.Count(logs.String(), `"msg":"helper_call"`) != 4 {
		t.Fatalf("unexpected logs: %s", logs.String())
	}
}

func TestReadinessExitAndArtifactAccounting(t *testing.T) {
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	callStart := time.Now()
	fresh := hostruntime.PersistentStatus{State: "running", StartedAt: callStart.Add(200 * time.Millisecond), Evidence: hostruntime.Evidence{GuestReady: true}}
	m.observeStart(callStart, 3*time.Second, fresh)
	// A replayed receipt (helper start before the call) is not a launch.
	m.observeStart(callStart, time.Second, hostruntime.PersistentStatus{State: "running", StartedAt: callStart.Add(-time.Hour), Evidence: hostruntime.Evidence{GuestReady: true}})
	m.observeResume(callStart, 2*time.Second, hostruntime.ResumeResult{Status: hostruntime.PersistentStatus{State: "running", StartedAt: callStart.Add(100 * time.Millisecond)}, CompletedAt: callStart.Add(1500 * time.Millisecond)})
	stop := hostruntime.PersistentStatus{OperationID: "a", Shutdown: &hostruntime.ShutdownEvidence{StopOperationID: "b", ProcessExited: true, Outcome: "forced_termination"}}
	m.observeExit(stop)
	m.observeExit(stop) // helper replay of the same receipt
	m.observeExit(hostruntime.PersistentStatus{OperationID: "c", Shutdown: &hostruntime.ShutdownEvidence{StopOperationID: "d", ProcessExited: true, Outcome: "novel\nvalue"}})
	m.observeArtifact("checkpoint", "x", 1<<20)
	m.observeArtifact("checkpoint", "x", 1<<20)
	m.relay("terminal", 1)
	m.relay("terminal", 1)
	m.relay("terminal", -1)
	out := scrapeNode(t, m)
	for _, want := range []string{
		`shapebox_node_vm_readiness_seconds_count{path="start",stage="boot_to_ready"} 1`,
		`shapebox_node_vm_readiness_seconds_bucket{path="start",stage="helper_admission",le="0.25"} 1`,
		`shapebox_node_vm_readiness_seconds_sum{path="start",stage="total"} 3`,
		`shapebox_node_vm_readiness_seconds_sum{path="resume",stage="restore_to_running"} 1.4`,
		`shapebox_node_vmm_exits_total{outcome="forced_termination"} 1`,
		`shapebox_node_vmm_exits_total{outcome="other"} 1`,
		`shapebox_node_artifact_bytes_total{kind="checkpoint"} 1.048576e+06`,
		`shapebox_node_artifacts_total{kind="checkpoint"} 1`,
		`shapebox_node_relay_tunnels{relay="terminal"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if m.registry.Refused() != 0 {
		t.Fatal("refused series")
	}
}

func TestCgroupAndFilesystemObservation(t *testing.T) {
	root := t.TempDir()
	prior := helperCgroupRoot
	helperCgroupRoot = root
	defer func() { helperCgroupRoot = prior }()
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	if out := scrapeNode(t, m); !strings.Contains(out, "shapebox_node_helper_cgroup_oom_kills_total NaN") {
		t.Fatalf("unread cgroup must be NaN:\n%s", out)
	}
	os.WriteFile(filepath.Join(root, "memory.events"), []byte("low 0\nhigh 0\nmax 4\noom 3\noom_kill 2\n"), 0o600)
	os.WriteFile(filepath.Join(root, "pids.current"), []byte("17\n"), 0o600)
	m.volumes = map[string]string{"state": root, "scratch": filepath.Join(root, "missing")}
	m.observeCgroup()
	m.observeFilesystems()
	out := scrapeNode(t, m)
	for _, want := range []string{
		"shapebox_node_helper_cgroup_oom_kills_total 2",
		"shapebox_node_helper_cgroup_oom_events_total 3",
		"shapebox_node_helper_cgroup_pids 17",
		`shapebox_node_filesystem_size_bytes{volume="state"} `,
		`shapebox_node_filesystem_readable{volume="state"} 1`,
		`shapebox_node_filesystem_readable{volume="scratch"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if strings.Count(out, `volume="scratch"`) != 1 || strings.Contains(out, root) {
		t.Fatalf("unreadable headroom exported or path leaked:\n%s", out)
	}
	for _, available := range []bool{true, false} {
		var err error
		if available {
			err = os.Mkdir(m.volumes["scratch"], 0700)
		} else {
			err = os.Remove(m.volumes["scratch"])
		}
		if err != nil {
			t.Fatal(err)
		}
		m.observeFilesystems()
		out = scrapeNode(t, m)
		want := "0"
		if available {
			want = "1"
		}
		if !strings.Contains(out, `shapebox_node_filesystem_readable{volume="scratch"} `+want) ||
			strings.Contains(out, root) || strings.Contains(out, `volume="runtime"`) {
			t.Fatalf("wrong volume status or path leak:\n%s", out)
		}
		for _, field := range []string{"free_bytes", "size_bytes", "free_inodes"} {
			if strings.Contains(out, "shapebox_node_filesystem_"+field+`{volume="scratch"}`) != available {
				t.Fatalf("stale or absent %s after availability changed to %v", field, available)
			}
		}
	}
}

// Every bounded label combination fits within the node registry budget.
func TestNodeSeriesWithinCap(t *testing.T) {
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range append(append([]string(nil), helperCalls...), "unknown") {
		for _, o := range callOutcomes {
			m.observeHelperCall(c, o, time.Millisecond)
		}
	}
	for _, p := range readinessPaths {
		for _, s := range readinessStages {
			m.readiness.With(p, s).Observe(1)
		}
	}
	vols := map[string]string{}
	for _, v := range filesystemVolumes {
		vols[v] = t.TempDir()
	}
	m.volumes = vols
	m.observeFilesystems()
	for _, k := range append(append([]string(nil), relayKinds...), "unknown") {
		m.relay(k, 1)
		m.relayTraffic().Bytes(k, 1, 1)
		m.relayTraffic().Connections(k, 1)
	}
	// Launch stage series are exported from start, for every path and stage.
	var launch hostruntime.LaunchStageSnapshot
	m.observeHelper(helperReply(time.Unix(1, 0), 1, launch), nil)
	for p := range launch.Stages {
		for st := range launch.Stages[p] {
			launch.Stages[p][st].Failures, launch.Stages[p][st].Overflow = 1, 1
		}
		launch.Launches[p] = [3]uint64{1, 1, 1}
	}
	m.observeHelper(helperReply(time.Unix(1, 0), 1, launch), nil)
	for _, w := range nodeWorkerKinds {
		m.workerError(w)
	}
	if m.registry.Refused() != 0 || m.registry.Series() > nodeSeriesCap {
		t.Fatalf("refused=%d series=%d", m.registry.Refused(), m.registry.Series())
	}
}

// A helper call gets its own span under the assignment's span: the event
// names it as span_id, and the traceparent the helper client sends carries
// it, so the helper's records name it as parent_span_id (OPS-04).
func TestHelperCallSpanParentsHelperRecords(t *testing.T) {
	var logs bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(prior)
	op := "0123456789abcdef0123456789abcdef"
	assignment := telemetry.StartSpan(context.Background(), op)
	parent := telemetry.SpanFrom(assignment)
	var inner telemetry.Span
	var sent string
	helperCall[int](nil, assignment, "runtime_stop", telemetry.Correlation{Operation: op}, func(ctx context.Context) (int, error) {
		inner = telemetry.SpanFrom(ctx)
		h := http.Header{}
		telemetry.SetHeader(ctx, h)
		sent = h.Get(telemetry.TraceparentHeader)
		return 0, nil
	})
	if inner.Trace != op || inner.Parent != parent.ID || inner.ID == parent.ID || sent != "00-"+op+"-"+inner.ID+"-00" {
		t.Fatalf("helper call span %+v under %+v, sent %q", inner, parent, sent)
	}
	var ev map[string]any
	if err := json.Unmarshal(logs.Bytes(), &ev); err != nil {
		t.Fatal(err)
	}
	if ev["trace_id"] != op || ev["span_id"] != inner.ID || ev["parent_span_id"] != parent.ID {
		t.Fatalf("helper_call event %v", ev)
	}
	// Outside an assignment the call is a root span named after its operation.
	helperCall[int](nil, context.Background(), "runtime_start", telemetry.Correlation{Operation: op}, func(ctx context.Context) (int, error) {
		inner = telemetry.SpanFrom(ctx)
		return 0, nil
	})
	if inner.Trace != op || inner.Parent != "" {
		t.Fatalf("root helper call span %+v", inner)
	}
}

func TestClassifiedExitObservations(t *testing.T) {
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	for _, class := range classifiedExitLabels {
		m.observeClassifiedExit(class)
	}
	m.observeClassifiedExit("machine-private-marker")
	m.observeClassifiedExit("")
	got := scrapeNode(t, m)
	if len(classifiedExitLabels) != 6 || strings.Contains(got, "machine-private-marker") || strings.Count(got, "shapebox_node_vmm_exit_observations_total{") != 6 || m.registry.Refused() != 0 {
		t.Fatal("unexpected series")
	}
	for _, class := range classifiedExitLabels {
		if !strings.Contains(got, `shapebox_node_vmm_exit_observations_total{class="`+class+`"} 1`) {
			t.Fatal("missing", class)
		}
	}
	if !strings.Contains(got, `shapebox_node_vmm_exits_total{outcome="forced_termination"} 0`) {
		t.Fatal("lookup counted as stop")
	}
}

func TestQualificationSmokeCallIncludesPreReceiptTime(t *testing.T) {
	var logs bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(prior)
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	const challenge = "0123456789abcdef0123456789abcdef"
	synctest.Test(t, func(t *testing.T) {
		receipt, _, elapsed, err := helperCall(m, t.Context(), "qualification_smoke", telemetry.Correlation{}, func(ctx context.Context) (hostruntime.Receipt, error) {
			headers := http.Header{}
			telemetry.SetHeader(ctx, headers)
			trace, _, ok := telemetry.ParseTraceparent(headers.Get(telemetry.TraceparentHeader))
			if !ok || trace == challenge || headers.Get(telemetry.OperationHeader) != "" {
				t.Fatal("expected an independent trace without an operation ID")
			}
			time.Sleep(29 * time.Second)
			start := time.Now()
			time.Sleep(83 * time.Second)
			return hostruntime.Receipt{OperationID: challenge, StartedAt: start, CompletedAt: time.Now(), Success: false}, nil
		})
		if err != nil || elapsed != 112*time.Second || receipt.CompletedAt.Sub(receipt.StartedAt) != 83*time.Second || receipt.Success || receipt.OperationID != challenge {
			t.Fatal("incorrect duration or altered receipt")
		}
	})
	var event map[string]any
	out := scrapeNode(t, m)
	if json.Unmarshal(logs.Bytes(), &event) != nil || event["duration_ms"] != float64(112000) || event["call"] != "qualification_smoke" ||
		strings.Contains(logs.String()+out, challenge) || !strings.Contains(out, `shapebox_node_helper_call_duration_seconds_sum{call="qualification_smoke",outcome="success"} 112`) {
		t.Fatal("unexpected qualification timing or exposed challenge")
	}
}

func TestHeartbeatHelperTiming(t *testing.T) {
	var logs bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(prior)
	m, err := newNodeMetrics()
	if err != nil {
		t.Fatal(err)
	}
	const secret = "/private/heartbeat/probe.sock"
	failure := errors.New(secret)
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			call    string
			delay   time.Duration
			err     error
			outcome string
		}{
			{"heartbeat_preflight", 9 * time.Second, nil, "success"},
			{"heartbeat_generation", 28 * time.Second, nil, "success"},
			{"heartbeat_preflight", time.Second, failure, "failure"},
			{"heartbeat_generation", time.Second, context.DeadlineExceeded, "canceled"},
		} {
			logs.Reset()
			ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
			deadline, _ := ctx.Deadline()
			value, _, elapsed, got := helperCall(m, ctx, tc.call, telemetry.Correlation{}, func(ctx context.Context) (string, error) {
				if d, ok := ctx.Deadline(); !ok || !deadline.Equal(d) || telemetry.Operation(ctx) != "" {
					t.Fatal("altered deadline or unexpected operation")
				}
				time.Sleep(tc.delay)
				return secret, tc.err
			})
			cancel()
			if got != tc.err || value != secret || elapsed != tc.delay {
				t.Fatal("altered result or duration")
			}
			var event map[string]any
			if json.Unmarshal(logs.Bytes(), &event) != nil || event["call"] != tc.call || event["outcome"] != tc.outcome || event["duration_ms"] != float64(tc.delay.Milliseconds()) || strings.Contains(logs.String(), secret) {
				t.Fatal("wrong helper event or leaked value")
			}
		}
	})
	out := scrapeNode(t, m)
	for _, series := range []string{
		`{call="heartbeat_preflight",outcome="success"} 9`,
		`{call="heartbeat_generation",outcome="success"} 28`,
		`{call="heartbeat_preflight",outcome="failure"} 1`,
		`{call="heartbeat_generation",outcome="canceled"} 1`,
	} {
		if !strings.Contains(out, "shapebox_node_helper_call_duration_seconds_sum"+series) || strings.Contains(out, secret) {
			t.Fatalf("missing or unsafe series %s", series)
		}
	}
}
