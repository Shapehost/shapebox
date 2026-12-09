package httpapi

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"strings"
)

// Recovery admission keeps the existing actor/project/pool and exact ledger
// checks inside Store. The HTTP body is never helper execution authority.
func (h *Handler) checkpointTransitionRecoveryRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/projects/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	if len(parts) != 4 || parts[0] == "" || parts[1] != "machines" || parts[2] == "" {
		return false
	}
	action := parts[3]
	switch action {
	case "checkpoint-transition-resume", "checkpoint-transition-cancel", "checkpoint-transition-cleanup", "checkpoint-transition-ambiguous", "checkpoint-transition-terminal", "checkpoint-transition-repair", "checkpoint-transition-no-delivery", "checkpoint-transition-disposal", "checkpoint-transition-ambiguous-disposal", "checkpoint-transition-predecessor-disposal":
	default:
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	if !transitionCanonical(w, r) {
		return true
	}
	respond := func(value any, replay bool, e error) {
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 202, map[string]any{"checkpoint": value, "replayed": replay})
		}
	}
	switch action {
	case "checkpoint-transition-resume":
		var in struct {
			Key           string `json:"key"`
			PreparationID string `json:"preparation_id"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.AdmitCheckpointTransition(r.Context(), actor, parts[0], parts[2], in.Key, in.PreparationID)
		respond(v, replay, e)
	case "checkpoint-transition-cancel":
		// G18: closes an admitted transition that never obtained launch
		// authority. The acknowledgement is required and typed (Q11 (b)).
		var in struct {
			Key                    string `json:"key"`
			CheckpointID           string `json:"checkpoint_id"`
			CommandSHA256          string `json:"command_sha256"`
			AcknowledgeClosedUnrun bool   `json:"acknowledge_closed_unrun"`
		}
		if !decodeTransition(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CancelCheckpointTransition(r.Context(), actor, parts[0], parts[2], in.Key, machines.TransitionCancelRequest{CheckpointID: in.CheckpointID, CommandSHA256: in.CommandSHA256, AcknowledgeClosedUnrun: in.AcknowledgeClosedUnrun})
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"cancellation": v, "replayed": replay})
		}
	case "checkpoint-transition-cleanup":
		var in struct {
			Key string `json:"key"`
		}
		if !decodeTransition(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.RequestCheckpointTransitionCleanup(r.Context(), actor, parts[0], parts[2], in.Key)
		respond(v, replay, e)

	case "checkpoint-transition-ambiguous":
		var in struct {
			Key       string                                       `json:"key"`
			Expected  checkpoint.TransitionOwnership               `json:"expected_ownership"`
			Authority hostruntime.TransitionExecutionAuthorization `json:"authority"`
			Prepared  hostruntime.PersistentOwnership              `json:"prepared"`
		}
		if !decodeTransition(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.RequestCheckpointTransitionAmbiguous(r.Context(), actor, parts[0], parts[2], in.Key, in.Expected, in.Authority, in.Prepared)
		respond(v, replay, e)

	case "checkpoint-transition-terminal":
		var in struct {
			Key            string                                  `json:"key"`
			Kind           string                                  `json:"kind"`
			Expected       checkpoint.TransitionOwnership          `json:"expected_ownership"`
			Unacknowledged *hostruntime.TransitionLaunchedIdentity `json:"unacknowledged,omitempty"`
		}
		if !decodeTransition(w, r, &in) {
			return true
		}
		value, replay, e := h.machines.RequestCheckpointTransitionTerminal(r.Context(), actor, parts[0], parts[2], in.Key, in.Kind, in.Expected, in.Unacknowledged)
		respond(value, replay, e)
	case "checkpoint-transition-repair", "checkpoint-transition-no-delivery":
		var in struct {
			Key       string                                       `json:"key"`
			Expected  checkpoint.TransitionOwnership               `json:"expected_ownership"`
			Authority hostruntime.TransitionExecutionAuthorization `json:"authority"`
		}
		if !decodeTransition(w, r, &in) {
			return true
		}
		if action == "checkpoint-transition-repair" {
			v, replay, e := h.machines.RequestCheckpointTransitionRepair(r.Context(), actor, parts[0], parts[2], in.Key, in.Expected, in.Authority)
			respond(v, replay, e)
		} else {
			v, replay, e := h.machines.RequestCheckpointTransitionNoDelivery(r.Context(), actor, parts[0], parts[2], in.Key, in.Expected, in.Authority)
			respond(v, replay, e)
		}
	default:
		var in struct {
			Key        string `json:"key"`
			TerminalID string `json:"terminal_operation_id"`
		}
		if !decodeTransition(w, r, &in) {
			return true
		}
		switch action {
		case "checkpoint-transition-disposal":
			v, replay, e := h.machines.RequestCheckpointTransitionDisposal(r.Context(), actor, parts[0], parts[2], in.Key, in.TerminalID)
			respond(v, replay, e)
		case "checkpoint-transition-ambiguous-disposal":
			v, replay, e := h.machines.RequestCheckpointTransitionAmbiguousDisposal(r.Context(), actor, parts[0], parts[2], in.Key, in.TerminalID)
			respond(v, replay, e)
		case "checkpoint-transition-predecessor-disposal":
			v, replay, e := h.machines.RequestCheckpointTransitionPredecessorDisposal(r.Context(), actor, parts[0], parts[2], in.Key, in.TerminalID)
			respond(v, replay, e)
		}
	}
	return true
}

func (h *Handler) checkpointTransitionCheckpointRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/projects/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	if len(parts) != 4 || parts[0] == "" || parts[1] != "checkpoints" || parts[2] == "" || (parts[3] != "transition-collect" && parts[3] != "transition-ownership-observation") {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != "POST" {
		failure(w, 405, "method_not_allowed")
		return true
	}
	if !transitionCanonical(w, r) {
		return true
	}
	if parts[3] == "transition-collect" {
		var in struct {
			Key string `json:"key"`
		}
		if !decodeTransition(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.RequestCheckpointTransitionCollect(r.Context(), actor, parts[0], parts[2], in.Key)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 202, map[string]any{"checkpoint": v, "replayed": replay})
		}
	} else {
		var in struct{}
		if !decodeTransition(w, r, &in) {
			return true
		}
		q, g, e := h.machines.RequestCheckpointTransitionOwnershipObservation(r.Context(), actor, parts[0], parts[2])
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"request": q, "grant": g})
		}
	}
	return true
}
