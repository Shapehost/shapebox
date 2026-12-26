package httpapi

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"strings"
)

func (h *Handler) checkpointColdRequest(w http.ResponseWriter, r *http.Request, actor, project, machine string) bool {
	if strings.HasSuffix(r.URL.Path, "/checkpoint-cold-recover-contained") {
		if r.Method != http.MethodPost {
			failure(w, 405, "method_not_allowed")
			return true
		}
		var in struct {
			Key         string `json:"key"`
			Terminate   bool   `json:"acknowledge_termination"`
			Acknowledge bool   `json:"acknowledge_target_data_loss"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.RecoverCheckpointColdContained(r.Context(), actor, project, machine, in.Key, in.Acknowledge, in.Terminate)
		if e != nil {
			machineError(w, e)
		} else {
			writeColdAdmission(w, r, "machine.checkpoint.cold-recover-contained", v, replay)
		}
		return true
	}
	if strings.HasSuffix(r.URL.Path, "/checkpoint-cold-recover-uncertain") {
		if r.Method != http.MethodPost {
			failure(w, 405, "method_not_allowed")
			return true
		}
		var in struct {
			Key         string `json:"key"`
			Acknowledge bool   `json:"acknowledge_target_data_loss"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.RecoverCheckpointColdLaunch(r.Context(), actor, project, machine, in.Key, in.Acknowledge)
		if e != nil {
			machineError(w, e)
		} else {
			writeColdAdmission(w, r, "machine.checkpoint.cold-recover-uncertain", v, replay)
		}
		return true
	}
	if strings.HasSuffix(r.URL.Path, "/checkpoint-cold-dispose") {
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
		v, replay, e := h.machines.DisposeCheckpointCold(r.Context(), actor, project, machine, in.Key)
		if e != nil {
			machineError(w, e)
		} else {
			writeColdAdmission(w, r, "machine.checkpoint.cold-dispose", v, replay)
		}
		return true
	}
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
		writeColdAdmission(w, r, "machine.checkpoint.cold-recover", v, replay)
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
	case "/v1/nodes/checkpoints/cold-authorize", "/v1/nodes/checkpoints/cold-disposal-authorize", "/v1/nodes/checkpoints/cold-launch-recovery-authorize", "/v1/nodes/checkpoints/cold-contained-recovery-authorize":
		var in struct {
			OperationID string `json:"operation_id"`
			Hash        string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		authorize := h.machines.AuthorizeCheckpointCold
		if strings.HasSuffix(r.URL.Path, "cold-disposal-authorize") {
			authorize = h.machines.AuthorizeCheckpointColdDisposal
		}
		if strings.HasSuffix(r.URL.Path, "cold-launch-recovery-authorize") {
			authorize = h.machines.AuthorizeCheckpointColdLaunchRecovery
		}
		if strings.HasSuffix(r.URL.Path, "cold-contained-recovery-authorize") {
			authorize = h.machines.AuthorizeCheckpointColdContainedRecovery
		}
		g, e := authorize(r.Context(), leaf, in.OperationID, in.Hash)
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
	case "/v1/nodes/checkpoints/cold-disposal-complete":
		var in hostruntime.CheckpointColdDisposalResult
		if !decodeCheckpointCleanup(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointColdDisposal(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"cold_recovery": v, "replayed": replay})
		}
	case "/v1/nodes/checkpoints/cold-contained-recovery-complete":
		var in hostruntime.CheckpointColdContainedRecoveryResult
		if !decodeCheckpointCleanup(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointColdContainedRecovery(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"cold_recovery": v, "replayed": replay})
		}
	case "/v1/nodes/checkpoints/cold-launch-recovery-complete":
		var in hostruntime.CheckpointColdLaunchRecoveryResult
		if !decodeCheckpointCleanup(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointColdLaunchRecovery(r.Context(), leaf, in)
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

// One cold record can contain several commands. A retry of the original
// recovery must still refer to that admission after a later disposal.
func writeColdAdmission(w http.ResponseWriter, r *http.Request, action string, v machines.CheckpointColdOperation, replay bool) {
	var op string
	switch {
	case action == "machine.checkpoint.cold-recover":
		op = v.OperationID
	case action == "machine.checkpoint.cold-recover-contained" && v.ContainedRecoveryCommand != nil:
		op = v.ContainedRecoveryCommand.OperationID
	case action == "machine.checkpoint.cold-recover-uncertain" && v.LaunchRecoveryCommand != nil:
		op = v.LaunchRecoveryCommand.OperationID
	case action == "machine.checkpoint.cold-dispose" && v.DisposalCommand != nil:
		op = v.DisposalCommand.OperationID
	}
	annotateRecovery(r, action, op, v.MachineID, v.NodeID)
	writeJSON(w, 202, map[string]any{"cold_recovery": v, "replayed": replay})
}
