package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"io"
	"net/http"
	"time"
)

const transitionEvidencePath = "/v1/linux-runtime/transition-evidence"

type transitionEvidenceRuntime interface {
	AssembleTransitionEvidence(context.Context, hostruntime.TransitionEvidenceRequest, string, hostruntime.PolicyObserver) (hostruntime.CheckpointTransitionEvidence, error)
}

func (h *runtimeHandler) serveTransitionEvidence(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.historicalGeneration != "" || h.transitionPolicy == nil {
		http.Error(w, "transition evidence unavailable", 404)
		return
	}
	if r.Method != "POST" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "invalid evidence request", 400)
		return
	}
	defer r.Body.Close()
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, hostruntime.CheckpointPrelaunchMaxBytes))
	d.DisallowUnknownFields()
	var q hostruntime.TransitionEvidenceRequest
	if d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF || !q.Valid() {
		http.Error(w, "invalid evidence request", 400)
		return
	}
	if q.NodeID != h.trust.NodeID {
		http.Error(w, "foreign evidence request", 403)
		return
	}
	m, ok := h.manager.(transitionEvidenceRuntime)
	if !ok {
		http.Error(w, "transition evidence unavailable", 404)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	if h.transitionContext != nil {
		ctx = h.transitionContext(ctx)
	}
	// Read-only assembly of retained, historically signed acceptances: accept
	// them under any trusted key, current first, as the CP does for its own
	// retained grants.
	var e hostruntime.CheckpointTransitionEvidence
	var err error
	for _, key := range h.trust.keys() {
		if e, err = m.AssembleTransitionEvidence(ctx, q, key, h.transitionPolicy); err == nil {
			break
		}
	}
	if err != nil || !q.Matches(e) {
		http.Error(w, "protected evidence unavailable", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(e)
}
func AssembleTransitionEvidence(ctx context.Context, socket string, q hostruntime.TransitionEvidenceRequest) (hostruntime.CheckpointTransitionEvidence, error) {
	var out hostruntime.CheckpointTransitionEvidence
	if !q.Valid() {
		return out, hostruntime.ErrInvalid
	}
	raw, err := json.Marshal(q)
	if err != nil {
		return out, err
	}
	err = helperRequest(ctx, socket, 0, 30*time.Second, "POST", transitionEvidencePath, bytes.NewReader(raw), &out)
	if err == nil && !q.Matches(out) {
		err = hostruntime.ErrRecoveryRequired
	}
	return out, err
}
