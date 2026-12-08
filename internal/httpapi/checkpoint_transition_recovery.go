package httpapi

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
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

func (h *Handler) nodeCheckpointTransitionAmbiguousRequest(w http.ResponseWriter, r *http.Request) bool {
	if !transitionCanonical(w, r) {
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/transition-ambiguous-prepare-authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		q, g, e := h.machines.PrepareCheckpointTransitionAmbiguous(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"request": q, "grant": g})
		}
	case "/v1/nodes/checkpoints/transition-ambiguous-authorize":
		var in hostruntime.TransitionAmbiguousExecution
		if !decodeFile(w, r, &in) {
			return true
		}
		g, e := h.machines.AuthorizeCheckpointTransitionAmbiguous(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"grant": g})
		}
	case "/v1/nodes/checkpoints/transition-ambiguous-complete":
		var in hostruntime.TransitionAmbiguousResult
		if !decodeFile(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointTransitionAmbiguous(r.Context(), leaf, in)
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

func (h *Handler) nodeCheckpointTransitionCleanupRequest(w http.ResponseWriter, r *http.Request) bool {
	if !transitionCanonical(w, r) {
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/transition-cleanup-authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeTransition(w, r, &in) {
			return true
		}
		x, g, e := h.machines.AuthorizeCheckpointTransitionCleanup(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"execution": x, "grant": g})
		}
	case "/v1/nodes/checkpoints/transition-cleanup-complete":
		var in hostruntime.TransitionCleanupResult
		if !decodeTransition(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointTransitionCleanup(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"operation_id": v.Command.OperationID, "command_sha256": v.Command.SHA256(), "result": in, "replayed": replay})
		}
	default:
		return false
	}
	return true
}

func (h *Handler) nodeCheckpointTransitionCollectRequest(w http.ResponseWriter, r *http.Request) bool {
	if !transitionCanonical(w, r) {
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/transition-collect-authorize":
		var in struct {
			OperationID   string `json:"operation_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		x, g, e := h.machines.AuthorizeCheckpointTransitionCollect(r.Context(), leaf, in.OperationID, in.CommandSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"execution": x, "grant": g})
		}
	case "/v1/nodes/checkpoints/transition-collect-complete":
		var in hostruntime.TransitionCollectResult
		if !decodeTransition(w, r, &in) {
			return true
		}
		v, replay, e := h.machines.CompleteCheckpointTransitionCollect(r.Context(), leaf, in)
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

func (h *Handler) nodeCheckpointTransitionObservationRequest(w http.ResponseWriter, r *http.Request) bool {
	if !transitionCanonical(w, r) {
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/checkpoints/transition-ownership-observation-authorize":
		var in struct {
			ChallengeID   string `json:"challenge_id"`
			RequestSHA256 string `json:"request_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		q, g, e := h.machines.AuthorizeCheckpointTransitionOwnershipObservation(r.Context(), leaf, in.ChallengeID, in.RequestSHA256)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"request": q, "grant": g})
		}
	case "/v1/nodes/checkpoints/transition-ownership-observation-complete":
		var in hostruntime.TransitionOwnershipObservationResult
		if !decodeFile(w, r, &in) {
			return true
		}
		replay, e := h.machines.CompleteCheckpointTransitionOwnershipObservation(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]any{"challenge_id": in.Request.ChallengeID, "result_sha256": in.SHA256(), "replayed": replay})
		}
	default:
		return false
	}
	return true
}
