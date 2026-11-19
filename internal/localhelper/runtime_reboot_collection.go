package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

const rebootCollectionPath = "/v1/linux-runtime/reboot-collection"

// serveRebootCollection is recovery-only. It accepts only a complete typed
// collection execution; journals and holds are retained on any failure.
func (h *runtimeHandler) serveRebootCollection(w http.ResponseWriter, r *http.Request) {
	if h.rebootRecovery == nil || h.generation == nil {
		http.Error(w, "reboot recovery disabled", 404)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid recovery request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2*hostruntime.MaxRebootContractBytes)
	var in hostruntime.RebootCollectionExecution
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid collection authority", 400)
		return
	}
	// Step 2 gate (design §7): typed refusal of version 3 authority.
	if hostruntime.RebootCollectionV3Refusal(in.Command, in.Graph) != nil {
		http.Error(w, hostruntime.RebootRefusalV3Unsupported, 400)
		return
	}
	if !in.Valid() {
		http.Error(w, "invalid collection authority", 400)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	result, err := hostruntime.CollectRegisteredRoot(ctx, *h.rebootRecovery, in, h.generation)
	if err != nil || !result.ValidFor(in.Command, in.Graph) {
		http.Error(w, "collection unavailable; retain authority, journals and holds", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func RuntimeRebootCollection(ctx context.Context, socket string, in hostruntime.RebootCollectionExecution) (hostruntime.RebootCollectionResult, error) {
	var result hostruntime.RebootCollectionResult
	if e := hostruntime.RebootCollectionV3Refusal(in.Command, in.Graph); e != nil {
		return result, e
	}
	if !in.Valid() {
		return result, hostruntime.ErrInvalid
	}
	raw, e := json.Marshal(in)
	if e != nil || len(raw) > 2*hostruntime.MaxRebootContractBytes {
		return result, hostruntime.ErrInvalid
	}
	if e := helperRequest(ctx, socket, 0, 125*time.Second, http.MethodPost, rebootCollectionPath, bytes.NewReader(raw), &result); e != nil {
		return result, e
	}
	if !result.ValidFor(in.Command, in.Graph) {
		return hostruntime.RebootCollectionResult{}, hostruntime.ErrRecoveryRequired
	}
	return result, nil
}
