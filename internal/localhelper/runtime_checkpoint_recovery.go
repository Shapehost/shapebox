package localhelper

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type RuntimeCheckpointRecoveryRequest struct {
	Probe hostruntime.CheckpointRecoveryProbe `json:"probe"`
	Grant executiongrant.Grant                `json:"grant"`
}
type runtimeCheckpointRecoveryObserver interface {
	ProbeCheckpointRecovery(context.Context, hostruntime.CheckpointRecoveryProbe) (hostruntime.CheckpointRecoveryProbeResult, error)
}

func (h *runtimeHandler) serveCheckpointRecovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid recovery probe", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	defer r.Body.Close()
	var in RuntimeCheckpointRecoveryRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || !in.Probe.ValidAt(time.Now().UTC()) {
		http.Error(w, "invalid recovery probe", 400)
		return
	}
	verify := func() bool {
		return in.Probe.ValidAt(time.Now().UTC()) && !in.Grant.Payload.ExpiresAt.After(in.Probe.ExpiresAt) && in.Probe.Resume.Command.Manifest.Source.NodeID == h.trust.NodeID && executiongrant.VerifyCheckpointFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.CheckpointRecoveryProbeScope, in.Probe.SHA256(), in.Probe.Resume.Command.Manifest.Source.NodeID, in.Probe.Resume.Command.Identity.NodeGenerationSHA256, in.Probe.Resume.Command.Identity.OperationID, time.Now().UTC()) == nil
	}
	if !verify() {
		http.Error(w, "invalid recovery probe authority", 403)
		return
	}
	manager, ok := h.manager.(runtimeCheckpointRecoveryObserver)
	if !ok {
		http.Error(w, "recovery probe unavailable", 409)
		return
	}
	// Historical observation must survive qualification drift; exact local
	// ownership and same-boot death are checked without granting fresh execution.
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	result, err := manager.ProbeCheckpointRecovery(ctx, in.Probe)
	if err != nil || !result.ValidFor(in.Probe) || !verify() {
		http.Error(w, "recovery probe unavailable", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}
func RuntimeCheckpointRecoveryProbe(ctx context.Context, socket string, probe hostruntime.CheckpointRecoveryProbe, grant executiongrant.Grant) (hostruntime.CheckpointRecoveryProbeResult, error) {
	in := RuntimeCheckpointRecoveryRequest{Probe: probe, Grant: grant}
	var out hostruntime.CheckpointRecoveryProbeResult
	if !in.Probe.ValidAt(time.Now().UTC()) {
		return out, hostruntime.ErrInvalid
	}
	if err := checkpointRequest(ctx, socket, "recovery-probe", in, &out); err != nil {
		return out, err
	}
	if !out.ValidFor(in.Probe) {
		return hostruntime.CheckpointRecoveryProbeResult{}, hostruntime.ErrInvalid
	}
	return out, nil
}
