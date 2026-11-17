package localhelper

import (
	"context"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"io"
	"mime"
	"net/http"
	"time"
)

type checkpointColdRuntime interface {
	ColdRecoverCheckpoint(context.Context, hostruntime.CheckpointColdRecoveryCommand) (hostruntime.CheckpointColdRecoveryResult, error)
	LookupCheckpointColdRecovery(context.Context, hostruntime.CheckpointColdRecoveryCommand) (hostruntime.CheckpointColdRecoveryResult, bool, error)
}
type checkpointColdRequest struct {
	Command hostruntime.CheckpointColdRecoveryCommand `json:"command"`
	Grant   executiongrant.Grant                      `json:"grant"`
}

func (h *runtimeHandler) serveCheckpointCold(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || e != nil || media != "application/json" {
		http.Error(w, "invalid cold recovery", 400)
		return
	}
	manager, ok := h.manager.(checkpointColdRuntime)
	if !ok {
		http.Error(w, "cold recovery unavailable", 409)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var in checkpointColdRequest
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || !in.Command.Valid() {
		http.Error(w, "invalid cold command", 400)
		return
	}
	c := in.Command
	if r.URL.Path == checkpointPrefix+"cold-lookup" {
		if c.Abort.Command.Resume.Manifest.Source.NodeID != h.trust.NodeID {
			http.Error(w, "invalid cold node", 403)
			return
		}
		out, found, e := manager.LookupCheckpointColdRecovery(r.Context(), c)
		if e != nil || found && !out.ValidFor(c) {
			http.Error(w, "cold lookup unavailable", 409)
			return
		}
		reply := checkpointLookup[hostruntime.CheckpointColdRecoveryResult]{Version: 1, CommandSHA256: c.SHA256(), Found: found}
		if found {
			reply.Result = &out
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reply)
		return
	}
	// Historical Abort remains unchanged. New execution authority must match the
	// currently qualified generation, while the disk/artifact pins remain exact.
	source := c.Abort.Command.Resume.Manifest.Source
	source.NodeGenerationSHA256 = c.Identity.NodeGenerationSHA256
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	verify := func() bool {
		return h.checkpointAuthority(ctx, in.Grant, executiongrant.CheckpointColdRecoveryScope, c.SHA256(), c.Identity.OperationID, source, c.Abort.Command.Resume.Manifest.Resources) == nil
	}
	// The committed check keeps the exact qualification comparison but uses the
	// request context, so the expired execution deadline cannot fail a local read.
	committed := func(at time.Time) error {
		return h.checkpointAuthorityAt(r.Context(), at, in.Grant, executiongrant.CheckpointColdRecoveryScope, c.SHA256(), c.Identity.OperationID, source, c.Abort.Command.Resume.Manifest.Resources)
	}
	if c.MachineCommandSHA256 == "" || !verify() {
		http.Error(w, "invalid cold authority", 403)
		return
	}
	out, e := manager.ColdRecoverCheckpoint(ctx, c)
	// A committed result is judged at its own completion time, not when the
	// response is written; the deadline was enforced before and during work.
	if e != nil || !out.ValidFor(c) || !committedResultAuthorized(in.Grant, out.CompletedAt, in.Grant.Payload.ExpiresAt, committed) {
		http.Error(w, "cold recovery unavailable", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}
func ColdRecoverCheckpoint(ctx context.Context, socket string, c hostruntime.CheckpointColdRecoveryCommand, g executiongrant.Grant) (hostruntime.CheckpointColdRecoveryResult, error) {
	var out hostruntime.CheckpointColdRecoveryResult
	if !c.Valid() || !time.Now().Before(g.Payload.ExpiresAt) {
		return out, hostruntime.ErrInvalid
	}
	e := checkpointRequest(ctx, socket, "cold", checkpointColdRequest{c, g}, &out)
	if e == nil && !out.ValidFor(c) {
		e = hostruntime.ErrInvalid
	}
	return out, e
}
func LookupCheckpointColdRecovery(ctx context.Context, socket string, c hostruntime.CheckpointColdRecoveryCommand) (hostruntime.CheckpointColdRecoveryResult, bool, error) {
	var out checkpointLookup[hostruntime.CheckpointColdRecoveryResult]
	var z hostruntime.CheckpointColdRecoveryResult
	if !c.Valid() {
		return z, false, hostruntime.ErrInvalid
	}
	e := checkpointRequest(ctx, socket, "cold-lookup", checkpointColdRequest{Command: c}, &out)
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
