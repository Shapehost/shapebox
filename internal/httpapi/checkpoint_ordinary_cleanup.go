package httpapi

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
)

func (h *Handler) checkpointOrdinaryCleanupRequest(w http.ResponseWriter, r *http.Request, actor, project, machine string) bool {
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	var in struct {
		Key string `json:"key"`
		machines.OrdinaryResumeCleanupAdmission
	}
	if !decodeTransition(w, r, &in) {
		return true
	}
	v, replay, e := h.machines.CleanupOrdinaryResume(r.Context(), actor, project, machine, in.Key, in.DisposalOperationID, in.HelperSHA256)
	if e != nil {
		machineError(w, e)
	} else {
		annotateOrdinaryCleanup(r, &v)
		writeJSON(w, 202, map[string]any{"cleanup": v, "replayed": replay})
	}
	return true
}

func annotateOrdinaryCleanup(r *http.Request, v *machines.OrdinaryResumeCleanupOperation) {
	source := &v.Command.Disposal.Command.Recovery.Command.Resume.Manifest.Source
	annotateRecovery(r, "machine.checkpoint.ordinary-resume-cleanup", v.Command.OperationID, source.MachineID, source.NodeID)
}

// Routed only through the existing POST/JSON and authenticated-node boundary.
func (h *Handler) nodeCheckpointOrdinaryCleanupRequest(w http.ResponseWriter, r *http.Request) bool {
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-next", "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-prepare-authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeTransition(w, r, &in) {
			return true
		}
		if r.URL.Path == "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-next" {
			v, e := h.machines.NextOrdinaryCleanupRepair(r.Context(), leaf, in.OperationID, in.CommandSHA256)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"repair": v})
			}
		} else {
			q, g, e := h.machines.PrepareOrdinaryCleanupRepair(r.Context(), leaf, in.OperationID, in.CommandSHA256)
			if e != nil {
				machineError(w, e)
			} else {
				writeJSON(w, 200, map[string]any{"request": q, "grant": g})
			}
		}
	case "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-authorize":
		var in hostruntime.OrdinaryResumeCleanupExecution
		if !decodeTransition(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeOrdinaryCleanupRepair(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}

	case "/v1/nodes/checkpoints/ordinary-resume-cleanup-next":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeTransition(w, r, &in) {
			return true
		}
		v, e := h.machines.NextOrdinaryResumeCleanup(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"cleanup": v})
		}

	case "/v1/nodes/checkpoints/ordinary-resume-cleanup-prepare-authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeTransition(w, r, &in) {
			return true
		}
		q, g, e := h.machines.PrepareOrdinaryResumeCleanup(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"request": q, "grant": g})
		}
	case "/v1/nodes/checkpoints/ordinary-resume-cleanup-authorize":
		var in hostruntime.OrdinaryResumeCleanupExecution
		if !decodeTransition(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeOrdinaryResumeCleanup(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/ordinary-resume-cleanup-complete":
		var in hostruntime.OrdinaryResumeCleanupResult
		if !decodeTransition(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteOrdinaryResumeCleanup(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"cleanup": v, "replayed": replay})
		}
	default:
		return false
	}
	return true
}
