package httpapi

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http"
)

func (h *Handler) nodeCheckpointTransitionLaunchRequest(w http.ResponseWriter, r *http.Request) bool {
	if !transitionCanonical(w, r) {
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/transition-resume-select", "/v1/nodes/checkpoints/transition-resume-prepare-authorize":
		var in struct {
			CheckpointID  string `json:"checkpoint_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		if r.URL.Path == "/v1/nodes/checkpoints/transition-resume-select" {
			v, e := h.machines.SelectCheckpointTransition(r.Context(), leaf, in.CheckpointID, in.CommandSHA256)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"checkpoint": v})
			}
		} else {
			q, g, e := h.machines.PrepareCheckpointTransitionResume(r.Context(), leaf, in.CheckpointID, in.CommandSHA256)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"request": q, "grant": g})
			}
		}
	case "/v1/nodes/checkpoints/transition-resume-authorization-lookup":
		var in hostruntime.TransitionResumeExecution
		if !decodeTransition(w, r, &in) {
			return true
		}
		g, found, e := h.machines.LookupCheckpointTransitionAuthorization(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g, "found": found})
		}
	case "/v1/nodes/checkpoints/transition-resume-authorize":
		var in hostruntime.TransitionResumeExecution
		if !decodeTransition(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeCheckpointTransitionResume(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/transition-resume-complete":
		var in hostruntime.TransitionResumeResult
		if !decodeTransition(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointTransitionResume(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"checkpoint": v, "replayed": replay})
		}
	default:
		return false
	}
	return true
}
