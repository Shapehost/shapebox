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

type checkpointColdRuntime interface {
	ColdRecoverCheckpointReceipt(context.Context, hostruntime.CheckpointColdRecoveryCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointColdRecoveryResult], error)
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
	until := in.Grant.Payload.ExpiresAt
	ctx, cancel := context.WithDeadline(r.Context(), until)
	defer cancel()
	entered := time.Now().UTC()
	verifyAt := func(ctx context.Context, at time.Time) bool {
		return h.checkpointAuthorityAt(ctx, in.Grant, executiongrant.CheckpointColdRecoveryScope, c.SHA256(), c.Identity.OperationID, source, c.Abort.Command.Resume.Manifest.Resources, at) == nil
	}
	if c.MachineCommandSHA256 == "" || !verifyAt(ctx, entered) {
		http.Error(w, "invalid cold authority", 403)
		return
	}
	out, e := manager.ColdRecoverCheckpointReceipt(ctx, c)
	// CKP-18/CKP-100: a returned receipt is already durable. A fresh one binds
	// the grant at its own completion time, inside the grant; a replay of this
	// helper's own receipt for the command binds at entry. The response time,
	// and the deadline of the execution context, decide nothing.
	at, ok := executedReceiptAt(out, in.Grant, out.Result.CompletedAt, entered, until)
	if e != nil || !out.Result.ValidFor(c) || !ok || !verifyAt(r.Context(), at) {
		http.Error(w, "cold recovery unavailable", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out.Result)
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
