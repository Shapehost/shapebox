package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/telemetry"
)

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	prior := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&b, nil)))
	t.Cleanup(func() { slog.SetDefault(prior) })
	return &b
}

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
	if ev["msg"] != "api_request" || ev["operation_id"] != op || ev["machine_id"] != "m1" || ev["node_id"] != "node-a" || ev["generation"] != float64(3) || ev["operation_type"] != "machine.start" || ev["route_class"] != "project" || ev["status"] != float64(202) || ev["request_id"] != rec.Header().Get(telemetry.RequestHeader) {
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
