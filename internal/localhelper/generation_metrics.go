package localhelper

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http"
)

const generationMetricsPath = "/v1/linux-smoke/generation-metrics"

type generationOperationKey struct{}

func generationMetricOperation(path string) string {
	switch path {
	case "/v1/linux-smoke/generation":
		return "observation"
	case snapshotExportPrefix + "begin", snapshotExportPrefix + "read", snapshotExportPrefix + "lookup", snapshotExportPrefix + "release":
		return "export"
	case publicationRestorePrefix + "begin", publicationRestorePrefix + "write", publicationRestorePrefix + "lookup", publicationRestorePrefix + "seal":
		return "import"
	default:
		return "other"
	}
}
func measuredGeneration(metrics *hostruntime.GenerationMetrics, observe generationOperation) generationOperation {
	if observe == nil {
		return nil
	}
	return func(ctx context.Context) (hostruntime.GenerationObservation, error) {
		operation, _ := ctx.Value(generationOperationKey{}).(string)
		return metrics.Measure(ctx, operation, observe)
	}
}
func serveGenerationMetrics(w http.ResponseWriter, r *http.Request, metrics *hostruntime.GenerationMetrics) {
	if r.URL.Path != generationMetricsPath || r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "invalid metrics request", 400)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		Scope       string                                `json:"scope"`
		Operations  [4]string                             `json:"operation_labels"`
		Roles       [7]string                             `json:"artifact_role_labels"`
		Outcomes    [4]string                             `json:"outcome_labels"`
		Bounds      [7]int64                              `json:"duration_bucket_upper_nanoseconds"`
		Measurement hostruntime.GenerationMetricsSnapshot `json:"measurement"`
	}{"process_lifetime_fresh_generation_validation", [4]string{"observation", "export", "import", "other"}, [7]string{"firecracker", "jailer", "kernel", "rootfs", "data", "initrd", "helper"}, [4]string{"success", "error", "canceled", "deadline"}, [7]int64{1000000, 10000000, 100000000, 1000000000, 10000000000, 60000000000, 600000000000}, metrics.Snapshot()})
}
