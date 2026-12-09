package localhelper

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// RuntimeCheckpointDamageProbeRequest is the node's request for one
// read-only damage diagnosis of a resume's checkpoint (CKP-10 slice S1,
// docs/design/checkpoint-damaged-recovery.md §2.1).
type RuntimeCheckpointDamageProbeRequest struct {
	Probe hostruntime.CheckpointDamageProbe `json:"probe"`
	Grant executiongrant.Grant              `json:"grant"`
}

type runtimeCheckpointDamageObserver interface {
	ProbeCheckpointDamage(context.Context, hostruntime.CheckpointDamageProbe) (hostruntime.CheckpointDamageObservation, error)
}

// serveCheckpointDamageProbe answers checkpoints/damage-probe. The grant binds
// the probe digest, this node, the resume's node generation and the resume
// operation, exactly as the refusal probe's grant does, and is verified
// before the diagnosis and again before the answer. The diagnosis changes
// nothing; only its class is logged, never a path, inode or errno text.
func (h *runtimeHandler) serveCheckpointDamageProbe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid checkpoint damage probe", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	defer r.Body.Close()
	var in RuntimeCheckpointDamageProbeRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || !in.Probe.ValidAt(time.Now().UTC()) {
		http.Error(w, "invalid checkpoint damage probe", 400)
		return
	}
	q := in.Probe
	c := q.Resume
	authorized := func() bool {
		now := time.Now().UTC()
		return q.ValidAt(now) && !in.Grant.Payload.ExpiresAt.After(q.ExpiresAt) && c.Manifest.Source.NodeID == h.trust.NodeID && executiongrant.VerifyCheckpointFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.CheckpointDamageProbeScope, q.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, now) == nil
	}
	if !authorized() {
		http.Error(w, "invalid checkpoint damage probe authority", 403)
		return
	}
	manager, ok := h.manager.(runtimeCheckpointDamageObserver)
	if !ok {
		http.Error(w, "checkpoint damage probe unavailable", 409)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	out, err := manager.ProbeCheckpointDamage(ctx, q)
	if err != nil || !out.ValidFor(q) || !authorized() {
		slog.Info("checkpoint_damage_probe", "checkpoint_id", c.Manifest.CheckpointID, "operation_id", c.Identity.OperationID, "outcome", "unavailable")
		http.Error(w, "checkpoint damage probe unavailable", 409)
		return
	}
	slog.Info("checkpoint_damage_probe", "checkpoint_id", c.Manifest.CheckpointID, "operation_id", c.Identity.OperationID, "outcome", "observed", "class", out.Diagnosis.Class)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// RuntimeCheckpointDamageProbe is the node's client for the probe route.
func RuntimeCheckpointDamageProbe(ctx context.Context, socket string, q hostruntime.CheckpointDamageProbe, g executiongrant.Grant) (hostruntime.CheckpointDamageObservation, error) {
	var out hostruntime.CheckpointDamageObservation
	if !q.ValidAt(time.Now().UTC()) {
		return out, hostruntime.ErrInvalid
	}
	if err := checkpointRequest(ctx, socket, "damage-probe", RuntimeCheckpointDamageProbeRequest{Probe: q, Grant: g}, &out); err != nil {
		return hostruntime.CheckpointDamageObservation{}, err
	}
	if !out.ValidFor(q) {
		return hostruntime.CheckpointDamageObservation{}, hostruntime.ErrInvalid
	}
	return out, nil
}
