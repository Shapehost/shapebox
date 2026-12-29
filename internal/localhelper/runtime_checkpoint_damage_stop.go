package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type runtimeDamageStopper interface {
	StopCheckpointDamageRuntime(context.Context, hostruntime.CheckpointDamageRecoveryResult, string, executiongrant.Grant, func() (string, string)) (hostruntime.PersistentStatus, error)
}

type damageStopRequest struct {
	Startup         hostruntime.CheckpointDamageRecoveryResult `json:"startup"`
	Grant           executiongrant.Grant                       `json:"grant"`
	StopOperationID string                                     `json:"stop_operation_id"`
}

type damageStopReply struct {
	StartupSHA256 string                       `json:"startup_sha256"`
	Status        hostruntime.PersistentStatus `json:"status"`
}

func (v damageStopReply) matches(in damageStopRequest) bool {
	s := v.Status
	return v.StartupSHA256 != "" && v.StartupSHA256 == in.Startup.SHA256() && s.State == "stopped" && s.Shutdown != nil && s.Shutdown.StopOperationID == in.StopOperationID && in.Startup.MatchesRuntimeObservation(s)
}

func (h *runtimeHandler) serveDamageStop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid recovery stop", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var in damageStopRequest
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || !operationIDValid(in.StopOperationID) || in.StopOperationID == in.Startup.Status.OperationID || in.Startup.SHA256() == "" {
		http.Error(w, "invalid recovery stop", 400)
		return
	}
	// Like ordinary stop, authorize against the original generation even
	// when the node can no longer qualify for new work.
	v := in.Startup.Status
	node := in.Startup.Command.Candidate.Fence.Command.Resume().Manifest.Source.NodeID
	generation := in.Startup.Command.Candidate.Identity.NodeGenerationSHA256
	trust := func() (string, string) { return h.trust.verifierFor(in.Grant), h.trust.NodeID }
	key, local := trust()
	if h.historicalGeneration != "" || local != node || executiongrant.VerifyStopFor(key, in.Grant, v.CommandSHA256, node, generation, v.OperationID, in.StopOperationID, time.Now().UTC()) != nil {
		http.Error(w, "invalid recovery stop authority", 403)
		return
	}
	manager, ok := h.manager.(runtimeDamageStopper)
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	if !ok || ctx.Err() != nil {
		http.Error(w, "recovery stop unavailable", 409)
		return
	}
	reply := damageStopReply{StartupSHA256: in.Startup.SHA256()}
	reply.Status, err = manager.StopCheckpointDamageRuntime(ctx, in.Startup, in.StopOperationID, in.Grant, trust)
	if err != nil || !reply.matches(in) {
		http.Error(w, "recovery stop unavailable", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(reply)
}

// RuntimeDamageStop uses only the dedicated root peer. Never retry
// through ordinary stop when the helper lacks recovery support.
func RuntimeDamageStop(ctx context.Context, socket string, startup hostruntime.CheckpointDamageRecoveryResult, g executiongrant.Grant, stop string) (hostruntime.PersistentStatus, error) {
	var zero hostruntime.PersistentStatus
	if !operationIDValid(stop) || stop == startup.Status.OperationID || startup.SHA256() == "" {
		return zero, hostruntime.ErrInvalid
	}
	in := damageStopRequest{startup, g, stop}
	var out damageStopReply
	if err := checkpointRequest(ctx, socket, "damage-stop", in, &out); err != nil {
		return zero, err
	}
	if !out.matches(in) {
		return zero, errors.New("invalid recovery stop reply")
	}
	return out.Status, nil
}
