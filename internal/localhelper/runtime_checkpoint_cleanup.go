package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"io"
	"mime"
	"net/http"
	"time"
)

type RuntimeCheckpointCleanupRequest struct {
	Command hostruntime.CheckpointCleanupCommand `json:"command"`
	Grant   executiongrant.Grant                 `json:"grant"`
}
type runtimeCheckpointCollector interface {
	CleanupCheckpoint(context.Context, hostruntime.CheckpointCleanupCommand) (hostruntime.CheckpointCleanupResult, error)
	LookupCheckpointCleanup(context.Context, hostruntime.CheckpointCleanupCommand) (hostruntime.CheckpointCleanupResult, bool, error)
}

func (h *runtimeHandler) serveCheckpointCleanup(w http.ResponseWriter, r *http.Request) {
	manager, ok := h.manager.(runtimeCheckpointCollector)
	if !ok {
		http.Error(w, "checkpoint cleanup disabled", 404)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid checkpoint cleanup request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 262144)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	decode := func(v any) bool { return d.Decode(v) == nil && d.Decode(&struct{}{}) == io.EOF }
	write := func(v any) { w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(v) }
	if r.URL.Path == checkpointPrefix+"cleanup-lookup" {
		var c hostruntime.CheckpointCleanupCommand
		if !decode(&c) || !c.Valid() {
			http.Error(w, "invalid checkpoint cleanup lookup", 400)
			return
		}
		if c.NodeID != h.trust.NodeID {
			http.Error(w, "foreign checkpoint cleanup", 403)
			return
		}
		result, found, e := manager.LookupCheckpointCleanup(r.Context(), c)
		if e != nil || (found && !result.ValidFor(c)) {
			http.Error(w, "checkpoint cleanup unavailable", 409)
			return
		}
		out := checkpointLookup[hostruntime.CheckpointCleanupResult]{Version: 1, CommandSHA256: c.SHA256(), Found: found}
		if found {
			out.Result = &result
		}
		write(out)
		return
	}
	var in RuntimeCheckpointCleanupRequest
	if !decode(&in) || !in.Command.Valid() {
		http.Error(w, "invalid checkpoint cleanup", 400)
		return
	}
	c := in.Command
	if c.NodeID != h.trust.NodeID || executiongrant.VerifyCheckpointFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.CheckpointCleanupScope, c.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now().UTC()) != nil {
		http.Error(w, "invalid checkpoint cleanup authority", 403)
		return
	}
	// Like ordinary deletion, cleanup survives qualification drift. The manager
	// validates the exact stopped ownership graph before touching any artifact.
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	result, e := manager.CleanupCheckpoint(ctx, c)
	if e != nil || !result.ValidFor(c) {
		http.Error(w, "checkpoint cleanup unavailable; retained ownership requires reconciliation", 409)
		return
	}
	write(result)
}
func RuntimeCheckpointCleanup(ctx context.Context, socket string, in RuntimeCheckpointCleanupRequest) (hostruntime.CheckpointCleanupResult, error) {
	var out hostruntime.CheckpointCleanupResult
	if !in.Command.Valid() {
		return out, errors.New("invalid checkpoint cleanup")
	}
	if e := checkpointRequest(ctx, socket, "cleanup", in, &out); e != nil {
		return out, e
	}
	if !out.ValidFor(in.Command) {
		return hostruntime.CheckpointCleanupResult{}, errors.New("invalid checkpoint cleanup binding")
	}
	return out, nil
}
func RuntimeCheckpointCleanupLookup(ctx context.Context, socket string, c hostruntime.CheckpointCleanupCommand) (hostruntime.CheckpointCleanupResult, bool, error) {
	var out checkpointLookup[hostruntime.CheckpointCleanupResult]
	var zero hostruntime.CheckpointCleanupResult
	if !c.Valid() {
		return zero, false, errors.New("invalid checkpoint cleanup lookup")
	}
	if e := checkpointRequest(ctx, socket, "cleanup-lookup", c, &out); e != nil {
		return zero, false, e
	}
	if out.Version != 1 || out.CommandSHA256 != c.SHA256() || out.Found != (out.Result != nil) || (out.Result != nil && !out.Result.ValidFor(c)) {
		return zero, false, errors.New("invalid checkpoint cleanup lookup binding")
	}
	if !out.Found {
		return zero, false, nil
	}
	return *out.Result, true, nil
}
