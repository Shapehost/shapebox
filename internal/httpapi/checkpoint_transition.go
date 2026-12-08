package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

const transitionAcceptPath = "/v1/nodes/checkpoints/transition-preparation-accept"

// These adapters approve evidence only. They neither admit nor sign execution.
func (h *Handler) checkpointTransitionRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	const policies = "/v1/checkpoint-transition-policies"
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	prepare := strings.HasPrefix(r.URL.Path, "/v1/projects/") && len(parts) == 4 && parts[0] != "" && parts[1] == "machines" && parts[2] != "" && parts[3] == "checkpoint-transition-prepare"
	policy := r.URL.Path == policies || strings.HasPrefix(r.URL.Path, policies+"/")
	if !prepare && !policy {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	if !transitionCanonical(w, r) {
		return true
	}
	if prepare {
		var in struct {
			Key              string                                   `json:"key"`
			PolicyID         string                                   `json:"policy_id"`
			ArtifactPolicyID string                                   `json:"artifact_policy_id"`
			Evidence         hostruntime.CheckpointTransitionEvidence `json:"evidence"`
		}
		if !decodeTransition(w, r, &in) {
			return true
		}
		result, replayed, err := h.machines.PrepareCheckpointTransition(r.Context(), actor, parts[0], parts[2], in.Key, in.PolicyID, in.ArtifactPolicyID, in.Evidence)
		if err != nil {
			machineError(w, err)
		} else {
			writeJSON(w, 200, map[string]any{"preparation": result, "replayed": replayed, "execution_authorized": false})
		}
		return true
	}
	if r.URL.Path == policies {
		var in struct {
			Key    string                                 `json:"key"`
			Pool   string                                 `json:"pool"`
			Policy hostruntime.CheckpointTransitionPolicy `json:"policy"`
		}
		if !decode(w, r, &in) {
			return true
		}
		if err := h.machines.ApproveCheckpointTransitionPolicy(r.Context(), actor, in.Pool, in.Key, in.Policy); err != nil {
			machineError(w, err)
		} else {
			writeJSON(w, 200, map[string]any{"policy_id": in.Policy.PolicyID, "policy_sha256": in.Policy.SHA256(), "execution_authorized": false})
		}
		return true
	}
	suffix := strings.Split(strings.TrimPrefix(r.URL.Path, policies+"/"), "/")
	if len(suffix) != 2 || suffix[0] == "" || suffix[1] != "revoke" {
		failure(w, 404, "not_found")
		return true
	}
	var in struct{}
	if !decode(w, r, &in) {
		return true
	}
	if err := h.machines.RevokeCheckpointTransitionPolicy(r.Context(), actor, suffix[0]); err != nil {
		machineError(w, err)
	} else {
		writeJSON(w, 200, map[string]any{"policy_id": suffix[0], "revoked": true, "execution_authorized": false})
	}
	return true
}
func transitionCanonical(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		failure(w, 400, "invalid_request")
		return false
	}
	return true
}
func decodeTransition(w http.ResponseWriter, r *http.Request, out any) bool {
	defer r.Body.Close()
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		failure(w, 400, "invalid_request")
		return false
	}
	return true
}

// Called only after POST/JSON, verified node TLS and browser-credential refusal.
func (h *Handler) checkpointTransitionAccept(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != transitionAcceptPath {
		return false
	}
	if !transitionCanonical(w, r) {
		return true
	}
	var in struct {
		PreparationID  string `json:"preparation_id"`
		EvidenceSHA256 string `json:"evidence_sha256"`
	}
	if !decode(w, r, &in) {
		return true
	}
	result, err := h.machines.AcceptCheckpointTransitionPreparation(r.Context(), r.TLS.PeerCertificates[0], in.PreparationID, in.EvidenceSHA256)
	if err != nil {
		machineError(w, err)
	} else {
		writeJSON(w, 200, map[string]any{"preparation": result, "execution_authorized": false})
	}
	return true
}
