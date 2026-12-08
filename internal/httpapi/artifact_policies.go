package httpapi

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http"
	"strings"
)

func (h *Handler) adminArtifactPolicyRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	const base = "/v1/node-artifact-policies"
	path := r.URL.Path
	if path != base && !strings.HasPrefix(path, base+"/") {
		return false
	}
	if h.enrollment == nil {
		failure(w, 404, "not_found")
		return true
	}
	switch {
	case path == base && r.Method == http.MethodGet:
		policies, err := h.enrollment.ListArtifactPolicies(r.Context(), actor)
		if err != nil {
			nodeError(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"policies": policies})
	case path == base && r.Method == http.MethodPost:
		var input struct {
			Pool      string                       `json:"pool"`
			Key       string                       `json:"key"`
			Artifacts hostruntime.RuntimeArtifacts `json:"artifacts"`
		}
		if !decode(w, r, &input) {
			return true
		}
		policy, err := h.enrollment.ApproveArtifacts(r.Context(), actor, input.Pool, input.Key, input.Artifacts)
		if err != nil {
			nodeError(w, err)
			return true
		}
		writeJSON(w, 200, policy)
	case strings.HasPrefix(path, base+"/") && r.Method == http.MethodPost:
		parts := strings.Split(strings.TrimPrefix(path, base+"/"), "/")
		if len(parts) != 2 || parts[1] != "revoke" {
			failure(w, 404, "not_found")
			return true
		}
		var input struct{}
		if !decode(w, r, &input) {
			return true
		}
		if err := h.enrollment.RevokeArtifactPolicy(r.Context(), actor, parts[0]); err != nil {
			nodeError(w, err)
			return true
		}
		w.WriteHeader(204)
	default:
		failure(w, 405, "method_not_allowed")
	}
	return true
}
