package httpapi

import (
	"net/http"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/telemetry"
)

// CKP-10 slice S2 (docs/design/checkpoint-damaged-recovery.md §2.2, §4.1):
// the tenant's fence route and the node's fence delivery routes. There is no
// reset route (owner decision Q2).

// checkpointDamageFenceTicket is what a project member sees of a fence: the
// operation and the class-level notice, never the command, whose diagnosis
// carries host identities (§4.3).
type checkpointDamageFenceTicket struct {
	OperationID       string `json:"operation_id"`
	CheckpointID      string `json:"checkpoint_id"`
	MachineID         string `json:"machine_id"`
	Reason            string `json:"reason"`
	DiskDataPreserved bool   `json:"disk_data_preserved"`
	OperatorDisposal  bool   `json:"operator_disposal"`
	Completed         bool   `json:"completed"`
}

// checkpointDamageFenceRequest serves POST
// /v1/projects/{project}/machines/{machine}/checkpoint-damage-fence.
func (h *Handler) checkpointDamageFenceRequest(w http.ResponseWriter, r *http.Request, actor, project, machine string) bool {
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
	}
	if !decodeFile(w, r, &in) {
		return true
	}
	v, replay, e := h.machines.FenceCheckpointDamage(r.Context(), actor, project, machine, in.Key)
	if e != nil {
		machineError(w, e)
		return true
	}
	telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: v.OperationID, Machine: v.MachineID, Node: v.NodeID}, "checkpoint.damage_fence")
	writeJSON(w, 202, map[string]any{"fence": checkpointDamageFenceTicket{OperationID: v.OperationID, CheckpointID: v.CheckpointID, MachineID: v.MachineID, Reason: v.Notice.Reason, DiskDataPreserved: v.Notice.DiskDataPreserved, OperatorDisposal: v.OperatorDisposal, Completed: v.Result != nil}, "replayed": replay})
	return true
}

// nodeCheckpointDamageFenceRequest serves the node's damage-fence-next,
// -authorize and -complete. Every answer is bound to the node's own
// checkpoint by the machines layer (checkpointNode, resolveNode).
func (h *Handler) nodeCheckpointDamageFenceRequest(w http.ResponseWriter, r *http.Request) bool {
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/damage-fence-next":
		var in struct{}
		if !decodeFile(w, r, &in) {
			return true
		}
		f, e := h.machines.NextCheckpointDamageFence(r.Context(), leaf)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"fence": f})
		}
	case "/v1/nodes/checkpoints/damage-fence-authorize":
		var in struct {
			CheckpointID  string `json:"checkpoint_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeCheckpointDamageFence(r.Context(), leaf, in.CheckpointID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/damage-fence-complete":
		var in hostruntime.CheckpointDamageFenceResult
		if !decodeCheckpointCleanup(w, r, &in) {
			return true
		}
		f, replay, e := h.machines.CompleteCheckpointDamageFence(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"fence": f, "replay": replay})
		}
	default:
		failure(w, 404, "not_found")
	}
	return true
}
