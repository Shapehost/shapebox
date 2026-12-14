package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/machines"
)

func TestAPICompatibilityErrors(t *testing.T) {
	machine := func(err error) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { machineError(w, fmt.Errorf("synthetic private detail: %w", err)) }
	}
	for _, tc := range []struct {
		name    string
		respond func(http.ResponseWriter)
		status  int
		retry   string
		body    string
	}{
		{"quota", machine(machines.ErrQuotaExceeded), 409, "", `{"error":"quota_exceeded"}`},
		{"capacity", machine(machines.ErrNoCapacity), 409, "", `{"error":"no_capacity"}`},
		{"retiring", machine(machines.ErrExecRetirementPending), 409, "", `{"error":"exec_retirement_pending","admission_status":"not_admitted","retryable":true}`},
		{"unknown", machine(errors.New("synthetic backend failure")), 503, "", `{"error":"temporarily_unavailable"}`},
		{"busy", func(w http.ResponseWriter) { authError(w, auth.ErrBusy) }, 429, "", `{"error":"try_later"}`},
		{"throttle", throttled, 429, "2", `{"error":"try_later"}`},
		{"stream", func(w http.ResponseWriter) { poolRefused(w, "too_many_streams", "user") }, 429, "2", `{"error":"too_many_streams","scope":"user"}`},
		{"rounded", func(w http.ResponseWriter) { rateLimited(w, "user", 1500*time.Millisecond) }, 429, "2", `{"error":"rate_limited","scope":"user"}`},
		{"minimum", func(w http.ResponseWriter) { rateLimited(w, "user", 0) }, 429, "1", `{"error":"rate_limited","scope":"user"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			tc.respond(w)
			if w.Code != tc.status || w.Header().Get("Retry-After") != tc.retry || w.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("status %d, Retry-After %q, type %q", w.Code, w.Header().Get("Retry-After"), w.Header().Get("Content-Type"))
			}
			var got, want map[string]any
			if json.Unmarshal([]byte(tc.body), &want) != nil || json.Unmarshal(w.Body.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("response differs from redacted error fixture")
			}
		})
	}
}
