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

const rebootRetirementPath = "/v1/linux-runtime/reboot-retirement"

func (h *runtimeHandler) serveRebootRetirement(w http.ResponseWriter, r *http.Request) {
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
	var in hostruntime.RebootRetirementExecution
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid recovery authority", 400)
		return
	}
	// Step 2 gate (design §7): typed refusal of version 3 authority.
	if hostruntime.RebootRetirementV3Refusal(in.Command, in.Graph) != nil {
		http.Error(w, hostruntime.RebootRefusalV3Unsupported, 400)
		return
	}
	if !in.Command.ValidFor(in.Graph) {
		http.Error(w, "invalid recovery authority", 400)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	result, err := hostruntime.RetireRegisteredRoot(ctx, *h.rebootRecovery, in, h.generation)
	if err != nil || !result.ValidFor(in.Command, in.Graph) {
		http.Error(w, "recovery unavailable; retain authority and journals", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}
func RuntimeRebootRetirement(ctx context.Context, socket string, in hostruntime.RebootRetirementExecution) (hostruntime.RebootRetirementResult, error) {
	var result hostruntime.RebootRetirementResult
	if e := hostruntime.RebootRetirementV3Refusal(in.Command, in.Graph); e != nil {
		return result, e
	}
	if !in.Command.ValidFor(in.Graph) {
		return result, hostruntime.ErrInvalid
	}
	raw, e := json.Marshal(in)
	if e != nil || len(raw) > 2*hostruntime.MaxRebootContractBytes {
		return result, hostruntime.ErrInvalid
	}
	if e := helperRequest(ctx, socket, 0, 35*time.Second, http.MethodPost, rebootRetirementPath, bytes.NewReader(raw), &result); e != nil {
		return result, e
	}
	if !result.ValidFor(in.Command, in.Graph) {
		return hostruntime.RebootRetirementResult{}, hostruntime.ErrRecoveryRequired
	}
	return result, nil
}
