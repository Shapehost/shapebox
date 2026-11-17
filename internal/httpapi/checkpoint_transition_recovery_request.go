package httpapi

import (
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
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
	case "checkpoint-transition-terminal", "checkpoint-transition-repair", "checkpoint-transition-no-delivery", "checkpoint-transition-disposal", "checkpoint-transition-ambiguous-disposal", "checkpoint-transition-predecessor-disposal":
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
