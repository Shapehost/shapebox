package httpapi

import (
	"net/http"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// checkpointSuspendResidueDisposalRequest serves
// /v1/projects/{p}/machines/{m}/checkpoint-suspend-residue-dispose (CKP-105
// follow-up S5b): POST admits the R4 residue disposal, GET reads it. Only a
// platform operator may do either (owner decision Q6); a project writer gets
// the typed 403 platform_operator_required.
func (h *Handler) checkpointSuspendResidueDisposalRequest(w http.ResponseWriter, r *http.Request, actor, project, machine string) bool {
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	switch r.Method {
	case http.MethodGet:
		v, e := h.machines.GetCheckpointSuspendResidueDisposal(r.Context(), actor, project, machine)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"disposal": v})
		}
	case http.MethodPost:
		var in struct {
			Key string `json:"key"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.DisposeCheckpointSuspendResidue(r.Context(), actor, project, machine, in.Key)
		if e != nil {
			machineError(w, e)
		} else {
			writeSuspendResidueDisposalAdmission(w, r, &v, replay)
		}
	default:
		failure(w, 405, "method_not_allowed")
	}
	return true
}

func writeSuspendResidueDisposalAdmission(w http.ResponseWriter, r *http.Request, v *machines.SuspendResidueDisposalOperation, replay bool) {
	annotateRecovery(r, "machine.checkpoint.suspend-residue-dispose", v.OperationID, v.MachineID, v.NodeID)
	writeJSON(w, http.StatusAccepted, map[string]any{"disposal": v, "replayed": replay})
}

// nodeCheckpointSuspendResidueDisposalRequest serves the node's delivery of
// the R4 residue disposal. The outer machine router enforces POST/JSON, no
// browser credentials, and mTLS.
func (h *Handler) nodeCheckpointSuspendResidueDisposalRequest(w http.ResponseWriter, r *http.Request) bool {
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/suspend-residue-next":
		var in struct{}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, e := h.machines.NextCheckpointSuspendResidueDisposal(r.Context(), leaf)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"disposal": v})
		}
	case "/v1/nodes/checkpoints/suspend-residue-authorize":
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeCheckpointSuspendResidueDisposal(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/suspend-residue-complete":
		var in hostruntime.SuspendResidueDisposalResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointSuspendResidueDisposal(r.Context(), leaf, in)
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
