package httpapi

import (
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"net/http"
)

func (h *Handler) checkpointColdRequest(w http.ResponseWriter, r *http.Request, actor, project, machine string) bool {
	if r.Method == http.MethodGet {
		v, e := h.machines.GetCheckpointColdRecovery(r.Context(), actor, project, machine)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"cold_recovery": v})
		}
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	var in struct {
		Key         string `json:"key"`
		Acknowledge bool   `json:"acknowledge_process_loss"`
	}
	if !decodeFile(w, r, &in) {
		return true
	}
	v, replay, e := h.machines.ColdRecoverCheckpoint(r.Context(), actor, project, machine, in.Key, in.Acknowledge)
	if e != nil {
		machineError(w, e)
	} else {
		writeJSON(w, 202, map[string]any{"cold_recovery": v, "replayed": replay})
	}
	return true
}
func (h *Handler) nodeCheckpointColdRequest(w http.ResponseWriter, r *http.Request) bool {
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/cold-next":
		var in struct{}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.NextCheckpointCold(r.Context(), leaf)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"cold_recovery": v})
		}
	case "/v1/nodes/checkpoints/cold-authorize":
		var in struct {
			OperationID string `json:"operation_id"`
			Hash        string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeCheckpointCold(r.Context(), leaf, in.OperationID, in.Hash)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/cold-complete":
		var in hostruntime.CheckpointColdRecoveryResult
		if !decodeCheckpointCleanup(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointCold(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"cold_recovery": v, "replayed": replay})
		}
	default:
		return false
	}
	return true
}
