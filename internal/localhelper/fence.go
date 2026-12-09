package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"io"
	"mime"
	"net/http"
	"time"
)

type fenceOperation func(context.Context, string) (hostruntime.FenceReceipt, error)

func serveFence(w http.ResponseWriter, r *http.Request, fence fenceOperation) {
	if fence == nil {
		http.Error(w, "smoke fencing disabled", 404)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid fence request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var input struct {
		OperationID string `json:"operation_id"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&input); err != nil || decoder.Decode(&struct{}{}) != io.EOF || !operationIDValid(input.OperationID) {
		http.Error(w, "invalid fence operation", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	result, err := fence(ctx, input.OperationID)
	if err != nil {
		http.Error(w, "operation cannot be fenced; inspect retained journal", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

// Fence prevents future launch of this exact absent operation. It cannot stop,
// adopt, or erase an existing attempt and does not grant readiness.
func Fence(ctx context.Context, path, id string) (hostruntime.FenceReceipt, error) {
	var out hostruntime.FenceReceipt
	if !operationIDValid(id) {
		return out, errors.New("canonical operation ID required")
	}
	body, _ := json.Marshal(map[string]string{"operation_id": id})
	if err := helperRequest(ctx, path, 0, 15*time.Second, http.MethodPost, "/v1/linux-smoke/fence", bytes.NewReader(body), &out); err != nil {
		return out, err
	}
	if !out.Valid() || out.OperationID != id {
		return hostruntime.FenceReceipt{}, errors.New("invalid fence acknowledgement")
	}
	return out, nil
}
