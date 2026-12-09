package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/telemetry"
)

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&b, nil)))
	t.Cleanup(func() { slog.SetDefault(prior) })
	return &b
}

// verifiedNode is the TLS state of a request whose client certificate
// verified against the node CA (nodeAuthenticated).
var verifiedNode = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{}}, VerifiedChains: [][]*x509.Certificate{{{}}}}

func TestCorrelateLogsAdmittedOperationOnly(t *testing.T) {
	logs := captureLogs(t)
	op := "0123456789abcdef0123456789abcdef"
	h := correlate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/start") {
			telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: op, Machine: "m1", Node: "node-a", Generation: 3}, "machine.start")
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/v1/projects/tenant-acme/machines/m1/start?secret=QUERY", strings.NewReader(`{"key":"BODY"}`))
	r.AddCookie(&http.Cookie{Name: "__Host-agents-cloud", Value: "SESSION-TOKEN"})
	h.ServeHTTP(rec, r)
	if len(rec.Header().Get(telemetry.RequestHeader)) != 16 {
		t.Fatal("request correlation header missing")
	}
	// An ordinary read is not logged.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v1/projects/tenant-acme/machines", nil))
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("want one event, got %d:\n%s", len(lines), logs)
	}
	var ev map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatal(err)
	}
	if ev["msg"] != "api_request" || ev["operation_id"] != op || ev["machine_id"] != "m1" || ev["node_id"] != "node-a" || ev["generation"] != float64(3) || ev["operation_type"] != "machine.start" || ev["route_class"] != "project" || ev["status"] != float64(202) || ev["request_id"] != rec.Header().Get(telemetry.RequestHeader) || ev["trace_id"] != op {
		t.Fatalf("unexpected event: %v", ev)
	}
	for _, leaked := range []string{"tenant-acme", "QUERY", "BODY", "SESSION-TOKEN", "/v1/"} {
		if strings.Contains(logs.String(), leaked) {
			t.Fatalf("leaked %q: %s", leaked, logs)
		}
	}
}

func TestCorrelateAcceptsOnlyOpaqueInboundOperation(t *testing.T) {
	logs := captureLogs(t)
	var seen []string
	h := correlate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, telemetry.Operation(r.Context()))
		w.WriteHeader(http.StatusConflict)
	}))
	for _, v := range []string{"0123456789abcdef0123456789abcdef", "not-an-id\nINJECT", "0123456789ABCDEF0123456789ABCDEF"} {
		r := httptest.NewRequest(http.MethodPost, "/v1/nodes/commands/next", nil)
		r.TLS = verifiedNode
		r.Header.Set(telemetry.OperationHeader, v)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	if seen[0] != "0123456789abcdef0123456789abcdef" || seen[1] != "" || seen[2] != "" {
		t.Fatalf("inbound operation acceptance: %q", seen)
	}
	if strings.Count(strings.TrimSpace(logs.String()), "\n") != 0 || strings.Contains(logs.String(), "INJECT") || !strings.Contains(logs.String(), `"route_class":"node"`) {
		t.Fatalf("expected exactly one refused node event: %s", logs)
	}
}

// Only a node request whose client certificate verified against the node CA
// continues an inbound traceparent; a tenant or browser request with the same
// header, or a TLS peer without a verified chain, starts a new trace and does
// not log the inbound operation header. A REV_S3 node agent sends no
// traceparent and is logged as before, operation ID included (OPS-04).
func TestCorrelateContinuesTraceOnlyFromVerifiedNodes(t *testing.T) {
	logs := captureLogs(t)
	const trace, parent = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	op := "0123456789abcdef0123456789abcdef"
	h := correlate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	verified := verifiedNode
	unverified := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{}}}
	for _, tc := range []struct {
		name      string
		state     *tls.ConnectionState
		header    bool
		continued bool
	}{
		{"verified node", verified, true, true},
		{"unverified peer", unverified, true, false},
		{"plain request", nil, true, false},
		{"REV_S3 node agent", verified, false, false},
	} {
		logs.Reset()
		r := httptest.NewRequest(http.MethodPost, "/v1/nodes/commands/desired", nil)
		r.TLS = tc.state
		r.Header.Set(telemetry.OperationHeader, op)
		if tc.header {
			r.Header.Set(telemetry.TraceparentHeader, "00-"+trace+"-"+parent+"-00")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var ev map[string]any
		if err := json.Unmarshal(logs.Bytes(), &ev); err != nil {
			t.Fatalf("%s: %v (%s)", tc.name, err, logs)
		}
		got := ev["trace_id"] == trace && ev["parent_span_id"] == parent
		// Only a verified node's operation header is logged.
		wantOp := any(nil)
		if tc.state == verified {
			wantOp = op
		}
		if got != tc.continued || ev["operation_id"] != wantOp || ev["span_id"] == nil || ev["status"] != float64(500) {
			t.Fatalf("%s: event %v", tc.name, ev)
		}
		if !tc.continued && ev["parent_span_id"] != nil {
			t.Fatalf("%s: parent from an untrusted caller: %v", tc.name, ev)
		}
		if rec.Header().Get(telemetry.TraceparentHeader) != "" {
			t.Fatalf("%s: traceparent echoed", tc.name)
		}
	}
}

// A tenant or browser request (no verified node certificate) cannot set the
// operation_id, or any other log field, of its own CP events through
// OperationHeader: on a checkpoint route that records an operation type but
// no operation ID, on a refused request and on a server error, nothing it
// sent is logged. A handler-recorded operation is still logged, and a
// verified node's header still is (log-correlation spoofing, review of #695).
func TestCorrelateIgnoresOperationHeaderFromTenants(t *testing.T) {
	logs := captureLogs(t)
	const spoofed, recorded = "5b0f5b0f5b0f5b0f5b0f5b0f5b0f5b0f", "0123456789abcdef0123456789abcdef"
	unverified := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{}}}
	h := correlate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if op := telemetry.Operation(r.Context()); op != "" && r.TLS != verifiedNode {
			t.Errorf("untrusted operation %q reached the handler context", op)
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/checkpoints"):
			telemetry.Annotate(r.Context(), telemetry.Correlation{Machine: "m1", Node: "node-a"}, "checkpoint.create")
			telemetry.Event(r.Context(), "handler_event")
			w.WriteHeader(http.StatusAccepted)
		case strings.HasSuffix(r.URL.Path, "/start"):
			telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: recorded, Machine: "m1"}, "machine.start")
			w.WriteHeader(http.StatusAccepted)
		case strings.HasSuffix(r.URL.Path, "/fail"):
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusConflict)
		}
	}))
	for _, state := range []*tls.ConnectionState{nil, unverified} {
		for _, path := range []string{"/v1/projects/p/machines/m1/checkpoints", "/v1/projects/p/machines/m1/start", "/v1/projects/p/fail", "/v1/projects/p/conflict", "/v1/nodes/commands/next"} {
			r := httptest.NewRequest(http.MethodPost, path, nil)
			r.TLS = state
			r.Header.Set(telemetry.OperationHeader, spoofed)
			h.ServeHTTP(httptest.NewRecorder(), r)
		}
	}
	if strings.Contains(logs.String(), spoofed) {
		t.Fatalf("tenant-chosen operation header was logged:\n%s", logs)
	}
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("%v: %s", err, logs)
		}
		events = append(events, ev)
	}
	// Per caller: handler_event + api_request (checkpoint), api_request
	// (start), api_request (5xx); the 409s carry no operation and are not logged.
	if len(events) != 8 {
		t.Fatalf("want 8 events, got %d:\n%s", len(events), logs)
	}
	for _, ev := range events {
		want := any(nil)
		if ev["operation_type"] == "machine.start" {
			want = recorded
		}
		if ev["operation_id"] != want {
			t.Fatalf("operation_id %v, want %v: %v", ev["operation_id"], want, ev)
		}
	}
	logs.Reset()
	r := httptest.NewRequest(http.MethodPost, "/v1/nodes/commands/next", nil)
	r.TLS = verifiedNode
	r.Header.Set(telemetry.OperationHeader, spoofed)
	h.ServeHTTP(httptest.NewRecorder(), r)
	var ev map[string]any
	if err := json.Unmarshal(logs.Bytes(), &ev); err != nil || ev["operation_id"] != spoofed || ev["route_class"] != "node" {
		t.Fatalf("verified node operation header not logged: %v %s", err, logs)
	}
}

// A verified node cannot relabel the operation the CP recorded for its call:
// on the exec-job report route the logged operation_id is the job the handler
// admitted, not a different operation header (SEC-70, review of #699).
func TestCorrelateRecordedOperationWinsOverNodeHeader(t *testing.T) {
	logs := captureLogs(t)
	const header, job = "5b0f5b0f5b0f5b0f5b0f5b0f5b0f5b0f", "0123456789abcdef0123456789abcdef"
	h := correlate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: job}, "exec_job.report")
		w.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequest(http.MethodPost, "/v1/nodes/exec-jobs/report", nil)
	r.TLS = verifiedNode
	r.Header.Set(telemetry.OperationHeader, header)
	h.ServeHTTP(httptest.NewRecorder(), r)
	var ev map[string]any
	if err := json.Unmarshal(logs.Bytes(), &ev); err != nil || ev["operation_id"] != job || ev["operation_type"] != "exec_job.report" || strings.Contains(logs.String(), header) {
		t.Fatalf("node header relabeled the recorded operation: %v %s", err, logs)
	}
}
