package httpapi

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
)

func (h *Handler) checkpointOrdinaryRecoveryRequest(w http.ResponseWriter, r *http.Request, actor, project, machine string) bool {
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
		machines.OrdinaryResumeRecoveryAdmission
	}
	if !decodeFile(w, r, &in) {
		return true
	}
	v, replay, e := h.machines.RequestOrdinaryResumeRecovery(r.Context(), actor, project, machine, in.Key, in.OrdinaryResumeRecoveryAdmission)
	if e != nil {
		machineError(w, e)
	} else {
		annotateOrdinaryRecovery(r, &v)
		writeJSON(w, 202, map[string]any{"recovery": v, "replayed": replay})
	}
	return true
}

func annotateOrdinaryRecovery(r *http.Request, v *machines.OrdinaryResumeRecoveryOperation) {
	source := &v.Command.Resume.Manifest.Source
	annotateRecovery(r, "machine.checkpoint.ordinary-resume-recovery", v.Command.OperationID, source.MachineID, source.NodeID)
}

// Routed only through the existing POST/JSON and authenticated-node boundary.
func (h *Handler) nodeCheckpointOrdinaryRecoveryRequest(w http.ResponseWriter, r *http.Request) bool {
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/ordinary-resume-recovery-next":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.NextOrdinaryResumeRecovery(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"recovery": v})
		}

	case "/v1/nodes/checkpoints/ordinary-resume-recovery-prepare-authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		q, g, e := h.machines.PrepareOrdinaryResumeRecovery(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"request": q, "grant": g})
		}
	case "/v1/nodes/checkpoints/ordinary-resume-recovery-authorize":
		var in hostruntime.OrdinaryResumeRecoveryExecution
		if !decodeFile(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeOrdinaryResumeRecovery(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/ordinary-resume-recovery-complete":
		var in hostruntime.OrdinaryResumeRecoveryResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteOrdinaryResumeRecovery(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"recovery": v, "replayed": replay})
		}
	default:
		return false
	}
	return true
}
