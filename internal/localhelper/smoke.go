package localhelper

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

const SmokeScope = "linux_smoke_only"

type SmokeResponse struct {
	Version int                 `json:"version"`
	Scope   string              `json:"scope"`
	Ready   bool                `json:"ready"`
	Receipt hostruntime.Receipt `json:"receipt"`
}
type smokeOperation func(context.Context, string) (hostruntime.Receipt, error)

func operationIDValid(id string) bool {
	b, e := hex.DecodeString(id)
	return e == nil && len(b) == 16 && hex.EncodeToString(b) == id
}
func serveSmoke(w http.ResponseWriter, r *http.Request, run smokeOperation) {
	if run == nil {
		http.Error(w, "smoke profile disabled", http.StatusNotFound)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid smoke request", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var input struct {
		OperationID string `json:"operation_id"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&input); err != nil || decoder.Decode(&struct{}{}) != io.EOF || !operationIDValid(input.OperationID) {
		http.Error(w, "invalid smoke operation", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	receipt, err := run(ctx, input.OperationID)
	if err != nil {
		http.Error(w, "smoke unavailable; inspect owned runtime journal", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(SmokeResponse{Version: ProtocolVersion, Scope: SmokeScope, Ready: false, Receipt: receipt})
}

// Smoke submits only a canonical operation identity to the authenticated helper.
// The helper's protected profile supplies every path and resource setting.
func Smoke(ctx context.Context, socketPath, operationID string) (SmokeResponse, error) {
	var result SmokeResponse
	if !operationIDValid(operationID) {
		return result, errors.New("canonical operation ID required")
	}
	body, _ := json.Marshal(map[string]string{"operation_id": operationID})
	if err := helperRequest(ctx, socketPath, 0, 125*time.Second, http.MethodPost, "/v1/linux-smoke", bytes.NewReader(body), &result); err != nil {
		return result, err
	}
	if result.Version != ProtocolVersion || result.Scope != SmokeScope || result.Ready || (result.Receipt.Version != 1 && result.Receipt.Version != 2) || result.Receipt.Scope != SmokeScope || result.Receipt.Ready || result.Receipt.OperationID != operationID {
		return SmokeResponse{}, errors.New("unsupported smoke response scope")
	}
	return result, nil
}
