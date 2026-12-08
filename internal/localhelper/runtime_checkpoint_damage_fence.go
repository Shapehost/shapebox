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

// RuntimeCheckpointDamageFenceRequest is the node's request for one damage
// fence (CKP-10 slice S2, docs/design/checkpoint-damaged-recovery.md §2.2).
type RuntimeCheckpointDamageFenceRequest struct {
	Command hostruntime.CheckpointDamageFenceCommand `json:"command"`
	Grant   executiongrant.Grant                     `json:"grant"`
}

type runtimeCheckpointDamageFencer interface {
	FenceCheckpointDamageReceipt(context.Context, hostruntime.CheckpointDamageFenceCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointDamageFenceResult], error)
	LookupCheckpointDamageFence(context.Context, hostruntime.CheckpointDamageFenceCommand) (hostruntime.CheckpointDamageFenceResult, bool, error)
}

type checkpointDamageFenceLookupRequest struct {
	Command hostruntime.CheckpointDamageFenceCommand `json:"command"`
}

// serveCheckpointDamageFence answers checkpoints/damage-fence and
// checkpoints/damage-fence-lookup. The fence grant binds the command digest,
// this node, the resume's node generation and the fence operation. A fresh
// receipt binds the grant at its completion time, a replay of this helper's
// own receipt at entry (CKP-18, CKP-100). The lookup is read-only and needs
// no grant, as every lookup. Only the class is logged.
func (h *runtimeHandler) serveCheckpointDamageFence(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid checkpoint damage fence", 400)
		return
	}
	manager, ok := h.manager.(runtimeCheckpointDamageFencer)
	if !ok {
		http.Error(w, "checkpoint damage fence unavailable", 409)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	decode := func(v any) bool { return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF }
	if r.URL.Path == checkpointPrefix+"damage-fence-lookup" {
		var in checkpointDamageFenceLookupRequest
		if !decode(&in) || !in.Command.Valid() {
			http.Error(w, "invalid checkpoint damage fence", 400)
			return
		}
		out, found, e := manager.LookupCheckpointDamageFence(r.Context(), in.Command)
		if e != nil || found && !out.ValidFor(in.Command) {
			http.Error(w, "checkpoint damage fence lookup unavailable", 409)
			return
		}
		reply := checkpointLookup[hostruntime.CheckpointDamageFenceResult]{Version: 1, CommandSHA256: in.Command.SHA256(), Found: found}
		if found {
			reply.Result = &out
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reply)
		return
	}
	var in RuntimeCheckpointDamageFenceRequest
	if !decode(&in) || !in.Command.Valid() {
		http.Error(w, "invalid checkpoint damage fence", 400)
		return
	}
	c := in.Command
	resume := c.Resume()
	authorizedAt := func(at time.Time) bool {
		return resume.Manifest.Source.NodeID == h.trust.NodeID && executiongrant.VerifyCheckpointFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.CheckpointDamageFenceScope, c.SHA256(), resume.Manifest.Source.NodeID, resume.Identity.NodeGenerationSHA256, c.OperationID, at) == nil
	}
	entered := time.Now().UTC()
	if !authorizedAt(entered) {
		http.Error(w, "invalid checkpoint damage fence authority", 403)
		return
	}
	until := in.Grant.Payload.ExpiresAt
	ctx, cancel := context.WithDeadline(r.Context(), until)
	defer cancel()
	out, e := manager.FenceCheckpointDamageReceipt(ctx, c)
	at, ok := executedReceiptAt(out, in.Grant, out.Result.CompletedAt, entered, until)
	if e != nil || !out.Result.ValidFor(c) || !ok || !authorizedAt(at) {
		slog.Info("checkpoint_damage_fence", "checkpoint_id", resume.Manifest.CheckpointID, "operation_id", c.OperationID, "outcome", "unavailable")
		http.Error(w, "checkpoint damage fence unavailable", 409)
		return
	}
	slog.Info("checkpoint_damage_fence", "checkpoint_id", resume.Manifest.CheckpointID, "operation_id", c.OperationID, "outcome", "fenced", "class", out.Result.Diagnosis.Class, "replay", out.Replayed())
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out.Result)
}

// RuntimeCheckpointDamageFence is the node's client for the fence route.
func RuntimeCheckpointDamageFence(ctx context.Context, socket string, c hostruntime.CheckpointDamageFenceCommand, g executiongrant.Grant) (hostruntime.CheckpointDamageFenceResult, error) {
	var out hostruntime.CheckpointDamageFenceResult
	if !c.Valid() {
		return out, hostruntime.ErrInvalid
	}
	if err := checkpointRequest(ctx, socket, "damage-fence", RuntimeCheckpointDamageFenceRequest{Command: c, Grant: g}, &out); err != nil {
		return hostruntime.CheckpointDamageFenceResult{}, err
	}
	if !out.ValidFor(c) {
		return hostruntime.CheckpointDamageFenceResult{}, hostruntime.ErrInvalid
	}
	return out, nil
}

// RuntimeCheckpointDamageFenceLookup is the node's lost-response lookup.
func RuntimeCheckpointDamageFenceLookup(ctx context.Context, socket string, c hostruntime.CheckpointDamageFenceCommand) (hostruntime.CheckpointDamageFenceResult, bool, error) {
	var reply checkpointLookup[hostruntime.CheckpointDamageFenceResult]
	if !c.Valid() {
		return hostruntime.CheckpointDamageFenceResult{}, false, hostruntime.ErrInvalid
	}
	if err := checkpointRequest(ctx, socket, "damage-fence-lookup", checkpointDamageFenceLookupRequest{Command: c}, &reply); err != nil {
		return hostruntime.CheckpointDamageFenceResult{}, false, err
	}
	if reply.Version != 1 || reply.CommandSHA256 != c.SHA256() || reply.Found != (reply.Result != nil) || reply.Found && !reply.Result.ValidFor(c) {
		return hostruntime.CheckpointDamageFenceResult{}, false, hostruntime.ErrInvalid
	}
	if !reply.Found {
		return hostruntime.CheckpointDamageFenceResult{}, false, nil
	}
	return *reply.Result, true, nil
}
