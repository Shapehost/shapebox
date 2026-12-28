package httpapi

import (
	"net/http"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func (h *Handler) checkpointResumeDisposalRequest(w http.ResponseWriter, r *http.Request, actor, project, machine string) bool {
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
		Key                   string `json:"key"`
		RetirementOperationID string `json:"retirement_operation_id"`
	}
	if !decodeFile(w, r, &in) {
		return true
	}
	v, replay, e := h.machines.DisposeCheckpointResume(r.Context(), actor, project, machine, in.Key, in.RetirementOperationID)
	if e != nil {
		machineError(w, e)
	} else {
		writeResumeDisposalAdmission(w, r, &v, replay)
	}
	return true
}

func writeResumeDisposalAdmission(w http.ResponseWriter, r *http.Request, v *machines.ResumeDisposalOperation, replay bool) {
	source := &v.Command.Retirement.Command.Resume.Manifest.Source
	annotateRecovery(r, "machine.checkpoint.resume-dispose", v.OperationID, source.MachineID, source.NodeID)
	writeJSON(w, http.StatusAccepted, map[string]any{"disposal": v, "replayed": replay})
}

// Routed only through the existing POST/JSON and authenticated-node boundary.
func (h *Handler) nodeCheckpointResumeDisposalRequest(w http.ResponseWriter, r *http.Request) bool {
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/resume-disposal-next":
		var in struct{}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.NextCheckpointResumeDisposal(r.Context(), leaf)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"disposal": v})
		}

	case "/v1/nodes/checkpoints/resume-disposal-prepare-authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		q, g, e := h.machines.PrepareCheckpointResumeDisposal(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"request": q, "grant": g})
		}
	case "/v1/nodes/checkpoints/resume-disposal-authorize":
		var in hostruntime.CheckpointResumeDisposalExecution
		if !decodeFile(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeCheckpointResumeDisposal(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/resume-disposal-complete":
		var in hostruntime.CheckpointResumeDisposalResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointResumeDisposal(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"disposal": v, "replayed": replay})
		}
	default:
		return false
	}
	return true
}

func (h *Handler) checkpointResumeDisposalGet(w http.ResponseWriter, r *http.Request, actor, project, machine, operation string) bool {
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodGet {
		failure(w, 405, "method_not_allowed")
		return true
	}
	v, e := h.machines.GetCheckpointResumeDisposal(r.Context(), actor, project, machine, operation)
	if e != nil {
		machineError(w, e)
	} else {
		writeJSON(w, 200, v)
	}
	return true
}
