package localhelper

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"io"
	"mime"
	"net/http"
	"time"
)

type TransitionOwnershipObservationRequest struct {
	Request hostruntime.TransitionOwnershipObservationRequest `json:"request"`
	Grant   executiongrant.Grant                              `json:"grant"`
}
type transitionOwnershipObserver interface {
	ObserveTransitionOwnership(context.Context, hostruntime.TransitionOwnershipObservationRequest, string) (hostruntime.TransitionOwnershipObservationResult, error)
}

func (h *runtimeHandler) serveTransitionOwnershipObservation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || e != nil || media != "application/json" {
		http.Error(w, "invalid ownership observation", 400)
		return
	}
	m, ok := h.manager.(transitionOwnershipObserver)
	if !ok {
		http.Error(w, "ownership observation unavailable", 409)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var in TransitionOwnershipObservationRequest
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || !in.Request.ValidAt(time.Now().UTC()) {
		http.Error(w, "invalid observation request", 400)
		return
	}
	q := in.Request
	c := q.Resume.Command
	authority := func() error {
		return executiongrant.VerifyCheckpointFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.CheckpointTransitionOwnershipObservationScope, q.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, time.Now().UTC())
	}
	if c.Manifest.Source.NodeID != h.trust.NodeID || !h.historicalGenerationAllowed(c.Identity.NodeGenerationSHA256) || authority() != nil || q.ExpiresAt.After(in.Grant.Payload.ExpiresAt) {
		http.Error(w, "invalid observation authority", 403)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), q.ExpiresAt)
	defer cancel()
	result, e := m.ObserveTransitionOwnership(ctx, q, h.trust.verifierFor(in.Grant))
	if e != nil || !result.ValidForIssuer(q, h.trust.verifierFor(in.Grant)) || authority() != nil || !q.ValidAt(time.Now().UTC()) {
		http.Error(w, "observation unavailable", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}
func ObserveTransitionOwnership(ctx context.Context, socket string, q hostruntime.TransitionOwnershipObservationRequest, g executiongrant.Grant) (hostruntime.TransitionOwnershipObservationResult, error) {
	var out hostruntime.TransitionOwnershipObservationResult
	if !q.ValidAt(time.Now().UTC()) {
		return out, hostruntime.ErrInvalid
	}
	e := checkpointRequest(ctx, socket, "transition-ownership-observation", TransitionOwnershipObservationRequest{q, g}, &out)
	if e == nil && (!out.ValidFor(q) || !q.ValidAt(time.Now().UTC())) {
		e = hostruntime.ErrInvalid
	}
	return out, e
}
