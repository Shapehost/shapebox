package httpapi

import (
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
)

func (h *Handler) checkpointOrdinaryDisposalRepairRequest(w http.ResponseWriter, r *http.Request, actor, project, machine string) bool {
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
		machines.OrdinaryDisposalRepairAdmission
	}
	if !decodeFile(w, r, &in) {
		return true
	}
	v, replay, e := h.machines.RepairOrdinaryResumeDisposal(r.Context(), actor, project, machine, in.Key, in.OrdinaryDisposalRepairAdmission)
	if e != nil {
		machineError(w, e)
	} else {
		annotateOrdinaryDisposalRepair(r, &v)
		writeJSON(w, 202, map[string]any{"repair": v, "replayed": replay})
	}
	return true
}

func annotateOrdinaryDisposalRepair(r *http.Request, v *machines.OrdinaryDisposalRepairOperation) {
	source := &v.Command.Recovery.Command.Resume.Manifest.Source
	annotateRecovery(r, "machine.checkpoint.ordinary-disposal-repair", v.Repair.OperationID, source.MachineID, source.NodeID)
}
