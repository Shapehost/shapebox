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

type checkpointColdLaunchRecoverer interface {
	RecoverCheckpointColdLaunchReceipt(context.Context, hostruntime.CheckpointColdLaunchRecoveryCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointColdLaunchRecoveryResult], error)
	LookupCheckpointColdLaunchRecovery(context.Context, hostruntime.CheckpointColdLaunchRecoveryCommand) (hostruntime.CheckpointColdLaunchRecoveryResult, bool, error)
}
type checkpointColdLaunchRecoveryRequest struct {
	Command hostruntime.CheckpointColdLaunchRecoveryCommand `json:"command"`
	Grant   executiongrant.Grant                            `json:"grant"`
}

func (h *runtimeHandler) serveCheckpointColdLaunchRecovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || e != nil || media != "application/json" {
		http.Error(w, "invalid cold launch recovery", 400)
		return
	}
	manager, ok := h.manager.(checkpointColdLaunchRecoverer)
	if !ok {
		http.Error(w, "cold launch recovery unavailable", 409)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var in checkpointColdLaunchRecoveryRequest
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || !in.Command.Valid() {
		http.Error(w, "invalid cold launch recovery command", 400)
		return
	}
	c := in.Command
	node := c.Cold.Abort.Command.Resume.Manifest.Source.NodeID
	if node != h.trust.NodeID {
		http.Error(w, "invalid cold launch recovery node", 403)
		return
	}
	if r.URL.Path == checkpointPrefix+"cold-launch-recovery-lookup" {
		result, found, e := manager.LookupCheckpointColdLaunchRecovery(r.Context(), c)
		if e != nil || found && !result.ValidFor(c) {
			http.Error(w, "cold launch recovery lookup unavailable", 409)
			return
		}
		out := checkpointLookup[hostruntime.CheckpointColdLaunchRecoveryResult]{Version: 1, CommandSHA256: c.SHA256(), Found: found}
		if found {
			out.Result = &result
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
		return
	}
	// Cleanup authority deliberately does not require current launch qualification.
	verifyAt := func(at time.Time) error {
		return executiongrant.VerifyCheckpointFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.CheckpointColdLaunchRecoveryScope, c.SHA256(), node, c.Cold.Identity.NodeGenerationSHA256, c.OperationID, at)
	}
	entered := time.Now().UTC()
	if verifyAt(entered) != nil {
		http.Error(w, "invalid cold launch recovery authority", 403)
		return
	}
	until := in.Grant.Payload.ExpiresAt
	ctx, cancel := context.WithDeadline(r.Context(), until)
	defer cancel()
	result, e := manager.RecoverCheckpointColdLaunchReceipt(ctx, c)
	// CKP-18/CKP-100: a returned receipt is already durable. A fresh one binds
	// the grant at its own completion time, inside the grant; a replay of this
	// helper's own receipt for the command binds at entry.
	at, ok := executedReceiptAt(result, in.Grant, result.Result.CompletedAt, entered, until)
	if e != nil || !result.Result.ValidFor(c) || !ok || verifyAt(at) != nil {
		http.Error(w, "cold launch recovery unavailable", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result.Result)
}
func RecoverCheckpointColdLaunch(ctx context.Context, socket string, c hostruntime.CheckpointColdLaunchRecoveryCommand, g executiongrant.Grant) (hostruntime.CheckpointColdLaunchRecoveryResult, error) {
	var z hostruntime.CheckpointColdLaunchRecoveryResult
	if !c.Valid() {
		return z, hostruntime.ErrInvalid
	}
	e := checkpointRequest(ctx, socket, "cold-launch-recovery", checkpointColdLaunchRecoveryRequest{c, g}, &z)
	if e == nil && !z.ValidFor(c) {
		e = hostruntime.ErrInvalid
	}
	return z, e
}
func LookupCheckpointColdLaunchRecovery(ctx context.Context, socket string, c hostruntime.CheckpointColdLaunchRecoveryCommand) (hostruntime.CheckpointColdLaunchRecoveryResult, bool, error) {
	var z hostruntime.CheckpointColdLaunchRecoveryResult
	if !c.Valid() {
		return z, false, hostruntime.ErrInvalid
	}
	var out checkpointLookup[hostruntime.CheckpointColdLaunchRecoveryResult]
	e := checkpointRequest(ctx, socket, "cold-launch-recovery-lookup", checkpointColdLaunchRecoveryRequest{Command: c}, &out)
	if e != nil {
		return z, false, e
	}
	if out.Version != 1 || out.CommandSHA256 != c.SHA256() || out.Found != (out.Result != nil) || out.Found && !out.Result.ValidFor(c) {
		return z, false, hostruntime.ErrInvalid
	}
	if out.Found {
		return *out.Result, true, nil
	}
	return z, false, nil
}
