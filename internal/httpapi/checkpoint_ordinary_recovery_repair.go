package httpapi

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
)

func (h *Handler) checkpointOrdinaryRecoveryRepairRequest(w http.ResponseWriter, r *http.Request, actor, project, machine string) bool {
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
		machines.OrdinaryResumeRecoveryRepairAdmission
	}
	if !decodeFile(w, r, &in) {
		return true
	}
	v, replay, e := h.machines.RequestOrdinaryResumeRecoveryRepair(r.Context(), actor, project, machine, in.Key, in.OrdinaryResumeRecoveryRepairAdmission)
	if e != nil {
		machineError(w, e)
	} else {
		annotateOrdinaryRecoveryRepair(r, &v)
		writeJSON(w, 202, map[string]any{"repair": v, "replayed": replay})
	}
	return true
}

func annotateOrdinaryRecoveryRepair(r *http.Request, v *machines.OrdinaryResumeRecoveryRepairOperation) {
	source := &v.Command.Command.Resume.Manifest.Source
	annotateRecovery(r, "machine.checkpoint.ordinary-resume-recovery-repair", v.Command.RepairID, source.MachineID, source.NodeID)
}

// Routed only through the existing POST/JSON and authenticated-node boundary.
func (h *Handler) nodeCheckpointOrdinaryRecoveryRepairRequest(w http.ResponseWriter, r *http.Request) bool {
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-next":
		var in struct {
			RepairID      string `json:"repair_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.NextOrdinaryResumeRecoveryRepair(r.Context(), leaf, in.RepairID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"repair": v})
		}

	case "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-prepare-authorize":
		var in struct {
			RepairID      string `json:"repair_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		q, g, e := h.machines.PrepareOrdinaryResumeRecoveryRepair(r.Context(), leaf, in.RepairID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"request": q, "grant": g})
		}
	case "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-authorize":
		var in hostruntime.OrdinaryResumeRecoveryRepairExecution
		if !decodeFile(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeOrdinaryResumeRecoveryRepair(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-complete":
		var in hostruntime.OrdinaryResumeRecoveryRepairResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteOrdinaryResumeRecoveryRepair(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"repair": v, "replayed": replay})
		}
	default:
		return false
	}
	return true
}
