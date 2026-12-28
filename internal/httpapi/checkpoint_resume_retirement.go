package httpapi

import (
	"net/http"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func (h *Handler) checkpointResumeRetirementRequest(w http.ResponseWriter, r *http.Request, actor, project, machine string) bool {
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
		Key                        string               `json:"key"`
		ExpectedOwnership          checkpoint.Ownership `json:"expected_ownership"`
		HistoricalHelperSHA256     string               `json:"historical_helper_sha256"`
		HistoricalProvenanceSHA256 string               `json:"historical_provenance_sha256"`
	}
	if !decodeFile(w, r, &in) {
		return true
	}
	v, replay, e := h.machines.RetireCheckpointResume(r.Context(), actor, project, machine, in.Key, in.ExpectedOwnership, in.HistoricalHelperSHA256, in.HistoricalProvenanceSHA256)
	if e != nil {
		machineError(w, e)
	} else {
		writeResumeRetirementAdmission(w, r, &v, replay)
	}
	return true
}

func writeResumeRetirementAdmission(w http.ResponseWriter, r *http.Request, v *machines.CheckpointOperation, replay bool) {
	var operation string
	if v.ResumeRetirementCommand != nil {
		operation = v.ResumeRetirementCommand.OperationID
	}
	annotateRecovery(r, "machine.checkpoint.resume-retire", operation, v.MachineID, v.NodeID)
	writeJSON(w, http.StatusAccepted, map[string]any{"checkpoint": v, "replayed": replay})
}

// Routed only through the existing POST/JSON and authenticated-node boundary.
func (h *Handler) nodeCheckpointResumeRetirementRequest(w http.ResponseWriter, r *http.Request) bool {
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/resume-retirement-prepare-authorize":
		var in struct {
			CheckpointID  string `json:"checkpoint_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		q, g, e := h.machines.PrepareCheckpointResumeRetirement(r.Context(), leaf, in.CheckpointID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"request": q, "grant": g})
		}
	case "/v1/nodes/checkpoints/resume-retirement-authorize":
		var in hostruntime.CheckpointResumeRetirementExecution
		if !decodeFile(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeCheckpointResumeRetirement(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/resume-retirement-complete":
		var in hostruntime.CheckpointResumeRetirementResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointResumeRetirement(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"checkpoint": v, "replayed": replay})
		}
	case "/v1/nodes/checkpoints/resume-retirement-refuse":
		// CKP-103: settle a retirement the helper durably refused back to
		// resuming. Releases nothing.
		var in hostruntime.CheckpointResumeRetirementRefusal
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.RefuseCheckpointResumeRetirement(r.Context(), leaf, in)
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
