package localhelper

import (
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The helper serves its process and launch counts only on an exact GET,
// strictly decodable by the node, within the default response bound, and
// carrying no path or identifier (OPS-10).
func TestServeProcessMetrics(t *testing.T) {
	rec := httptest.NewRecorder()
	serveProcessMetrics(rec, httptest.NewRequest(http.MethodGet, ProcessMetricsPath, nil))
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d headers %v", rec.Code, rec.Header())
	}
	var got ProcessMetrics
	if err := decodeHelperResponse(rec.Body.Bytes(), &got); err != nil || !got.Valid() {
		t.Fatalf("decode %v %+v", err, got)
	}
	if got.OpenFDs <= 0 || got.Goroutines <= 0 || !got.StartedAt.Equal(processStartedAt) {
		t.Fatalf("values %+v", got)
	}
	for _, r := range []*http.Request{
		httptest.NewRequest(http.MethodPost, ProcessMetricsPath, nil),
		httptest.NewRequest(http.MethodGet, ProcessMetricsPath+"?x=1", nil),
		httptest.NewRequest(http.MethodGet, ProcessMetricsPath, strings.NewReader("{}")),
	} {
		rec := httptest.NewRecorder()
		serveProcessMetrics(rec, r)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s %s: %d", r.Method, r.URL, rec.Code)
		}
	}
}

// The largest possible reply still fits the node's default response bound.
func TestProcessMetricsReplyWithinBound(t *testing.T) {
	prior := processMetricsNow
	defer func() { processMetricsNow = prior }()
	max := ProcessMetrics{Version: 1, Scope: processMetricsScope, StartedAt: time.Now(), OpenFDs: math.MaxInt64, MaxFDs: math.MaxInt64, Goroutines: math.MaxInt64}
	for p := range max.Launch.Stages {
		for s := range max.Launch.Stages[p] {
			m := &max.Launch.Stages[p][s]
			for i := range m.Buckets {
				m.Buckets[i] = math.MaxUint64
			}
			m.Overflow, m.Nanoseconds, m.Failures = math.MaxUint64, math.MaxUint64, math.MaxUint64
		}
		max.Launch.Launches[p] = [3]uint64{math.MaxUint64, math.MaxUint64, math.MaxUint64}
	}
	processMetricsNow = func() ProcessMetrics { return max }
	rec := httptest.NewRecorder()
	serveProcessMetrics(rec, httptest.NewRequest(http.MethodGet, ProcessMetricsPath, nil))
	if n := rec.Body.Len(); n >= responseLimit {
		t.Fatalf("reply %d bytes, bound %d", n, responseLimit)
	}
	var got ProcessMetrics
	if err := decodeHelperResponse(rec.Body.Bytes(), &got); err != nil || got.Launch != max.Launch {
		t.Fatalf("round trip %v", err)
	}
}

func TestProcessMetricsValid(t *testing.T) {
	ok := ProcessMetrics{Version: 1, Scope: processMetricsScope, StartedAt: time.Now(), OpenFDs: -1, MaxFDs: -1, Goroutines: -1}
	if !ok.Valid() {
		t.Fatal("unknown values refused")
	}
	for _, bad := range []func(*ProcessMetrics){
		func(m *ProcessMetrics) { m.Version = 2 },
		func(m *ProcessMetrics) { m.Scope = "other" },
		func(m *ProcessMetrics) { m.StartedAt = time.Time{} },
		func(m *ProcessMetrics) { m.OpenFDs = -2 },
		func(m *ProcessMetrics) { m.MaxFDs = -2 },
		func(m *ProcessMetrics) { m.Goroutines = -2 },
	} {
		m := ok
		bad(&m)
		if m.Valid() {
			t.Fatalf("accepted %+v", m)
		}
	}
}
