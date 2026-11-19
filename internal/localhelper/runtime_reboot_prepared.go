package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"io"
	"mime"
	"net/http"
	"time"
)

const rebootPreparePath = "/v1/linux-runtime/reboot-prepare"
const rebootCommitPath = "/v1/linux-runtime/reboot-commit"

func (h *runtimeHandler) serveRebootPrepared(w http.ResponseWriter, r *http.Request) {
	if h.rebootPreparations == nil {
		http.Error(w, "recovery preparation disabled", 404)
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || e != nil || media != "application/json" {
		http.Error(w, "invalid recovery request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2*hostruntime.MaxRebootContractBytes)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var out any
	if r.URL.Path == rebootPreparePath {
		var in hostruntime.RebootRetirementExecution
		if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF {
			http.Error(w, "invalid preparation", 400)
			return
		}
		// Step 2 gate (design §7): typed refusal of version 3 authority.
		if hostruntime.RebootRetirementV3Refusal(in.Command, in.Graph) != nil {
			http.Error(w, hostruntime.RebootRefusalV3Unsupported, 400)
			return
		}
		out, e = h.rebootPreparations.Prepare(r.Context(), in)
	} else {
		var in hostruntime.RebootPreparedCommit
		if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF {
			http.Error(w, "invalid prepared authority", 400)
			return
		}
		out, e = h.rebootPreparations.Commit(r.Context(), in)
	}
	if e != nil {
		http.Error(w, "recovery preparation unavailable; retain fence and journals", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(out)
}
func RuntimePrepareReboot(ctx context.Context, socket string, in hostruntime.RebootRetirementExecution) (hostruntime.RebootPreparation, error) {
	var out hostruntime.RebootPreparation
	if e := hostruntime.RebootRetirementV3Refusal(in.Command, in.Graph); e != nil {
		return out, e
	}
	raw, e := json.Marshal(in)
	if e != nil || len(raw) > 2*hostruntime.MaxRebootContractBytes {
		return out, hostruntime.ErrInvalid
	}
	e = helperRequest(ctx, socket, 0, 125*time.Second, http.MethodPost, rebootPreparePath, bytes.NewReader(raw), &out)
	if e != nil {
		return out, e
	}
	if !out.ValidFor(in.Command, in.Graph) {
		return hostruntime.RebootPreparation{}, hostruntime.ErrInvalid
	}
	return out, nil
}
func RuntimeCommitReboot(ctx context.Context, socket string, in hostruntime.RebootPreparedCommit) (hostruntime.RebootRetirementResult, error) {
	var out hostruntime.RebootRetirementResult
	raw, e := json.Marshal(in)
	if e != nil {
		return out, e
	}
	e = helperRequest(ctx, socket, 0, 35*time.Second, http.MethodPost, rebootCommitPath, bytes.NewReader(raw), &out)
	return out, e
}
