package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// RuntimeSuspendRecoveryProbeRequest is the node's request for one read-only
// observation of a suspend that failed after its durable intent (CKP-105
// follow-up, slice S2 of docs/design/checkpoint-post-pause-recovery.md).
type RuntimeSuspendRecoveryProbeRequest struct {
	Probe hostruntime.SuspendRecoveryProbe `json:"probe"`
	Grant executiongrant.Grant             `json:"grant"`
}

type runtimeSuspendRecoveryObserver interface {
	ProbeSuspendRecovery(context.Context, hostruntime.SuspendRecoveryProbe) (hostruntime.SuspendRecoveryObservation, error)
}

// suspendRecoveryUndecided is the 409 body while the owner's Inspect gets no
// answer: no observation was made, and the node probes again later.
const suspendRecoveryUndecided = "suspend recovery probe undecided"

// serveSuspendRecoveryProbe answers checkpoints/suspend-recovery-probe. The
// grant is historical authority, like recovery-probe: it binds the probe
// digest, the node, the suspend's node generation and the suspend operation,
// and is verified before the manager and again before the answer. It does not
// require the current host generation to equal the suspend's: a helper
// restart or a reboot changes that generation, and the probe exists to observe
// exactly the owner such a restart lost (R4). The probe changes nothing.
func (h *runtimeHandler) serveSuspendRecoveryProbe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid suspend recovery probe", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	defer r.Body.Close()
	var in RuntimeSuspendRecoveryProbeRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || !in.Probe.ValidAt(time.Now().UTC()) {
		http.Error(w, "invalid suspend recovery probe", 400)
		return
	}
	s := in.Probe.Suspend.Source
	verify := func() bool {
		now := time.Now().UTC()
		return in.Probe.ValidAt(now) && !in.Grant.Payload.ExpiresAt.After(in.Probe.ExpiresAt) && s.NodeID == h.trust.NodeID && executiongrant.VerifyCheckpointFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.CheckpointSuspendRecoveryProbeScope, in.Probe.SHA256(), s.NodeID, s.NodeGenerationSHA256, s.SuspendOperationID, now) == nil
	}
	if !verify() {
		http.Error(w, "invalid suspend recovery probe authority", 403)
		return
	}
	manager, ok := h.manager.(runtimeSuspendRecoveryObserver)
	if !ok {
		http.Error(w, "suspend recovery probe unavailable", 409)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	result, err := manager.ProbeSuspendRecovery(ctx, in.Probe)
	if errors.Is(err, hostruntime.ErrSuspendRecoveryUndecided) {
		slog.Info("checkpoint_suspend_recovery_probe", "checkpoint_id", in.Probe.Suspend.CheckpointID, "operation_id", s.SuspendOperationID, "outcome", "undecided")
		http.Error(w, suspendRecoveryUndecided, 409)
		return
	}
	if err != nil || !result.ValidFor(in.Probe) || !verify() {
		slog.Info("checkpoint_suspend_recovery_probe", "checkpoint_id", in.Probe.Suspend.CheckpointID, "operation_id", s.SuspendOperationID, "outcome", "unavailable")
		http.Error(w, "suspend recovery probe unavailable", 409)
		return
	}
	slog.Info("checkpoint_suspend_recovery_probe", "checkpoint_id", in.Probe.Suspend.CheckpointID, "operation_id", s.SuspendOperationID, "outcome", "observed", "class", string(result.Class), "residue", len(result.Residue))
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

// RuntimeSuspendRecoveryProbe is the node's client for the probe route.
func RuntimeSuspendRecoveryProbe(ctx context.Context, socket string, probe hostruntime.SuspendRecoveryProbe, grant executiongrant.Grant) (hostruntime.SuspendRecoveryObservation, error) {
	in := RuntimeSuspendRecoveryProbeRequest{Probe: probe, Grant: grant}
	var out hostruntime.SuspendRecoveryObservation
	if !in.Probe.ValidAt(time.Now().UTC()) {
		return out, hostruntime.ErrInvalid
	}
	if err := checkpointRequest(ctx, socket, "suspend-recovery-probe", in, &out); err != nil {
		return out, err
	}
	if !out.ValidFor(in.Probe) {
		return hostruntime.SuspendRecoveryObservation{}, hostruntime.ErrInvalid
	}
	return out, nil
}
