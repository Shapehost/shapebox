package httpapi

import (
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"net/http"
)

// Routed only through the existing POST/JSON and authenticated-node boundary.
func (h *Handler) nodeCheckpointTransitionTerminalRequest(w http.ResponseWriter, r *http.Request) bool {
	if !transitionCanonical(w, r) {
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/transition-terminal-prepare-authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		q, g, e := h.machines.PrepareCheckpointTransitionTerminal(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"request": q, "grant": g})
		}
	case "/v1/nodes/checkpoints/transition-terminal-authorize":
		var in hostruntime.TransitionTerminalExecution
		if !decodeFile(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeCheckpointTransitionTerminal(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/transition-terminal-complete":
		var in hostruntime.TransitionTerminalResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointTransitionTerminal(r.Context(), leaf, in)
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

// Routed only through the existing POST/JSON and authenticated-node boundary.
func (h *Handler) nodeCheckpointTransitionDisposalRequest(w http.ResponseWriter, r *http.Request) bool {
	if !transitionCanonical(w, r) {
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/transition-disposal-prepare-authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		q, g, e := h.machines.PrepareCheckpointTransitionDisposal(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"request": q, "grant": g})
		}
	case "/v1/nodes/checkpoints/transition-disposal-authorize":
		var in hostruntime.TransitionDisposalExecution
		if !decodeFile(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeCheckpointTransitionDisposal(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/transition-disposal-complete":
		var in hostruntime.TransitionDisposalResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointTransitionDisposal(r.Context(), leaf, in)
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

// Routed only through the existing POST/JSON and authenticated-node boundary.
func (h *Handler) nodeCheckpointTransitionAmbiguousDisposalRequest(w http.ResponseWriter, r *http.Request) bool {
	if !transitionCanonical(w, r) {
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/transition-ambiguous-disposal-prepare-authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		q, g, e := h.machines.PrepareCheckpointTransitionAmbiguousDisposal(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"request": q, "grant": g})
		}
	case "/v1/nodes/checkpoints/transition-ambiguous-disposal-authorize":
		var in hostruntime.TransitionAmbiguousDisposalExecution
		if !decodeFile(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeCheckpointTransitionAmbiguousDisposal(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/transition-ambiguous-disposal-complete":
		var in hostruntime.TransitionAmbiguousDisposalResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointTransitionAmbiguousDisposal(r.Context(), leaf, in)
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

// Routed only through the existing POST/JSON and authenticated-node boundary.
func (h *Handler) nodeCheckpointTransitionPredecessorDisposalRequest(w http.ResponseWriter, r *http.Request) bool {
	if !transitionCanonical(w, r) {
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/transition-predecessor-disposal-prepare-authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		q, g, e := h.machines.PrepareCheckpointTransitionPredecessorDisposal(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"request": q, "grant": g})
		}
	case "/v1/nodes/checkpoints/transition-predecessor-disposal-authorize":
		var in hostruntime.TransitionPredecessorDisposalExecution
		if !decodeFile(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeCheckpointTransitionPredecessorDisposal(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/transition-predecessor-disposal-complete":
		var in hostruntime.TransitionPredecessorDisposalResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointTransitionPredecessorDisposal(r.Context(), leaf, in)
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
