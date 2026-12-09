package localhelper

import (
	"context"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGenerationMetricsStrictBoundedReadout(t *testing.T) {
	m := &hostruntime.GenerationMetrics{}
	for _, target := range []string{generationMetricsPath + "?", generationMetricsPath + "?token=secret", "/other"} {
		w := httptest.NewRecorder()
		serveGenerationMetrics(w, httptest.NewRequest("GET", target, nil), m)
		if w.Code != 400 {
			t.Fatal(target, w.Code)
		}
	}
	w := httptest.NewRecorder()
	serveGenerationMetrics(w, httptest.NewRequest("POST", generationMetricsPath, nil), m)
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	w = httptest.NewRecorder()
	serveGenerationMetrics(w, httptest.NewRequest("GET", generationMetricsPath, nil), m)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || w.Body.Len() > 16384 || strings.Contains(w.Body.String(), "secret") {
		t.Fatal(w.Code, w.Body.Len())
	}
}
func TestMeasuredGenerationPreservesInvocationAndOperation(t *testing.T) {
	m := &hostruntime.GenerationMetrics{}
	calls := 0
	wrapped := measuredGeneration(m, func(context.Context) (hostruntime.GenerationObservation, error) {
		calls++
		return hostruntime.GenerationObservation{}, nil
	})
	ctx := context.WithValue(context.Background(), generationOperationKey{}, generationMetricOperation(publicationRestorePrefix+"write"))
	wrapped(ctx)
	wrapped(ctx)
	if calls != 2 || m.Snapshot().Operations[2].Count != 2 {
		t.Fatal(calls, m.Snapshot())
	}
	if generationMetricOperation("/v1/linux-runtime/snapshot-export/secret") != "other" {
		t.Fatal("unbounded path label")
	}
}
