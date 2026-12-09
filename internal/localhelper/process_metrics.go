package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"runtime"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/metrics"
)

// ProcessMetricsPath serves the helper's own process and launch-stage
// counts to the node agent, which re-exports them on its loopback metrics
// listener (OPS-10). It is a read-only GET on the UID-checked helper socket.
// A REV_S3 helper does not know the route and answers 400, which the node
// reports as unknown (NaN), so mixed versions keep working.
const ProcessMetricsPath = "/v1/helper/process-metrics"

const (
	processMetricsVersion = 1
	processMetricsScope   = "helper_process"
)

// ProcessMetrics is the helper's reply. Every value is a count; no path,
// identifier or label value is carried. -1 means unknown.
type ProcessMetrics struct {
	Version int    `json:"version"`
	Scope   string `json:"scope"`
	// StartedAt identifies the helper process: the node rebases its counters
	// when it changes (a helper restart resets the launch counts).
	StartedAt  time.Time                       `json:"started_at"`
	OpenFDs    int64                           `json:"open_fds"`
	MaxFDs     int64                           `json:"max_fds"`
	Goroutines int64                           `json:"goroutines"`
	Launch     hostruntime.LaunchStageSnapshot `json:"launch"`
}

var processStartedAt = time.Now().UTC()

// processMetricsNow is replaced by tests.
var processMetricsNow = func() ProcessMetrics {
	fds := int64(-1)
	if v := metrics.OpenFDs(); !math.IsNaN(v) {
		fds = int64(v)
	}
	return ProcessMetrics{Version: processMetricsVersion, Scope: processMetricsScope, StartedAt: processStartedAt, OpenFDs: fds, MaxFDs: maxOpenFiles(), Goroutines: int64(runtime.NumGoroutine()), Launch: hostruntime.DefaultLaunchStageMetrics.Snapshot()}
}

func serveProcessMetrics(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != ProcessMetricsPath || r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "invalid metrics request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(processMetricsNow())
}

// Valid reports whether m is a version 1 helper process reply with values in
// range.
func (m ProcessMetrics) Valid() bool {
	return m.Version == processMetricsVersion && m.Scope == processMetricsScope && !m.StartedAt.IsZero() && m.OpenFDs >= -1 && m.MaxFDs >= -1 && m.Goroutines >= -1
}

// ProcessMetricsOf reads the helper's process metrics.
func ProcessMetricsOf(ctx context.Context, socketPath string) (ProcessMetrics, error) {
	var out ProcessMetrics
	if err := helperRequest(ctx, socketPath, 0, 5*time.Second, http.MethodGet, ProcessMetricsPath, nil, &out); err != nil {
		return ProcessMetrics{}, err
	}
	if !out.Valid() {
		return ProcessMetrics{}, errors.New("invalid helper process metrics")
	}
	return out, nil
}
