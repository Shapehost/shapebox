package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http"
	"strings"
	"time"
)

const LookupScope = "linux_smoke_history"

type LookupResponse struct {
	Version     int                  `json:"version"`
	Scope       string               `json:"scope"`
	Ready       bool                 `json:"ready"`
	OperationID string               `json:"operation_id"`
	Fenced      bool                 `json:"fenced"`
	Found       bool                 `json:"found"`
	Receipt     *hostruntime.Receipt `json:"receipt,omitempty"`
}

func serveLookup(w http.ResponseWriter, r *http.Request, lookup smokeOperation) {
	if lookup == nil {
		http.Error(w, "smoke inspection disabled", 404)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/v1/linux-smoke/receipts/")
	if r.Method != http.MethodGet || !operationIDValid(id) || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "invalid inspection request", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	receipt, err := lookup(ctx, id)
	out := LookupResponse{Version: ProtocolVersion, Scope: LookupScope, OperationID: id}
	switch {
	case errors.Is(err, hostruntime.ErrNotFound):
	case errors.Is(err, hostruntime.ErrFenced):
		out.Fenced = true
	case err != nil:
		http.Error(w, "journal unavailable; inspection required", 409)
		return
	default:
		out.Found = true
		out.Receipt = &receipt
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// Lookup returns history only. A missing record is not permission to replace an
// uncertain attempt: a later launch could still use the same identity.
func Lookup(ctx context.Context, path, id string) (LookupResponse, error) {
	var out LookupResponse
	if !operationIDValid(id) {
		return out, errors.New("canonical operation ID required")
	}
	if err := helperRequest(ctx, path, 0, 15*time.Second, http.MethodGet, "/v1/linux-smoke/receipts/"+id, nil, &out); err != nil {
		return out, err
	}
	if out.Version != ProtocolVersion || out.Scope != LookupScope || out.Ready || out.OperationID != id || out.Found != (out.Receipt != nil) || (out.Fenced && out.Found) {
		return LookupResponse{}, errors.New("invalid history response")
	}
	if r := out.Receipt; r != nil {
		if r.OperationID != id || r.Scope != SmokeScope || r.Ready || !r.Evidence.CleanupVerified || (r.Version != 1 && r.Version != 2) {
			return LookupResponse{}, errors.New("invalid historical receipt")
		}
	}
	return out, nil
}
