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

type RuntimeCheckpointCollectRequest struct {
	Command hostruntime.CheckpointCollectCommand `json:"command"`
	Grant   executiongrant.Grant                 `json:"grant"`
}
type runtimeHistoricalCheckpointCollector interface {
	CollectCheckpoint(context.Context, hostruntime.CheckpointCollectCommand) (hostruntime.CheckpointCollectResult, error)
	LookupCheckpointCollect(context.Context, hostruntime.CheckpointCollectCommand) (hostruntime.CheckpointCollectResult, bool, error)
}

func (h *runtimeHandler) serveCheckpointCollect(w http.ResponseWriter, r *http.Request) {
	manager, ok := h.manager.(runtimeHistoricalCheckpointCollector)
	if !ok {
		http.Error(w, "checkpoint collect disabled", 404)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid checkpoint collect request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 262144)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	decode := func(v any) bool { return d.Decode(v) == nil && d.Decode(&struct{}{}) == io.EOF }
	write := func(v any) { w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(v) }
	if r.URL.Path == checkpointPrefix+"collect-lookup" {
		var c hostruntime.CheckpointCollectCommand
		if !decode(&c) || !c.Valid() {
			http.Error(w, "invalid checkpoint collect lookup", 400)
			return
		}
		if c.NodeID != h.trust.NodeID {
			http.Error(w, "foreign checkpoint collect", 403)
			return
		}
		result, found, e := manager.LookupCheckpointCollect(r.Context(), c)
		if e != nil || (found && !result.ValidFor(c)) {
			http.Error(w, "checkpoint collect unavailable", 409)
			return
		}
		out := checkpointLookup[hostruntime.CheckpointCollectResult]{Version: 1, CommandSHA256: c.SHA256(), Found: found}
		if found {
			out.Result = &result
		}
		write(out)
		return
	}
	var in RuntimeCheckpointCollectRequest
	if !decode(&in) || !in.Command.Valid() {
		http.Error(w, "invalid checkpoint collect", 400)
		return
	}
	c := in.Command
	if c.NodeID != h.trust.NodeID || executiongrant.VerifyCheckpointFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.CheckpointCollectScope, c.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now().UTC()) != nil {
		http.Error(w, "invalid checkpoint collect authority", 403)
		return
	}
	// Collection survives qualification drift; the manager authenticates exact
	// historical exit and lineage without deleting the current runtime.
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	result, e := manager.CollectCheckpoint(ctx, c)
	if e != nil || !result.ValidFor(c) {
		http.Error(w, "checkpoint collect unavailable; retained ownership requires reconciliation", 409)
		return
	}
	write(result)
}
func RuntimeCheckpointCollect(ctx context.Context, socket string, in RuntimeCheckpointCollectRequest) (hostruntime.CheckpointCollectResult, error) {
	var out hostruntime.CheckpointCollectResult
	if !in.Command.Valid() {
		return out, errors.New("invalid checkpoint collect")
	}
	if e := checkpointRequest(ctx, socket, "collect", in, &out); e != nil {
		return out, e
	}
	if !out.ValidFor(in.Command) {
		return hostruntime.CheckpointCollectResult{}, errors.New("invalid checkpoint collect binding")
	}
	return out, nil
}
func RuntimeCheckpointCollectLookup(ctx context.Context, socket string, c hostruntime.CheckpointCollectCommand) (hostruntime.CheckpointCollectResult, bool, error) {
	var out checkpointLookup[hostruntime.CheckpointCollectResult]
	var zero hostruntime.CheckpointCollectResult
	if !c.Valid() {
		return zero, false, errors.New("invalid checkpoint collect lookup")
	}
	if e := checkpointRequest(ctx, socket, "collect-lookup", c, &out); e != nil {
		return zero, false, e
	}
	if out.Version != 1 || out.CommandSHA256 != c.SHA256() || out.Found != (out.Result != nil) || (out.Result != nil && !out.Result.ValidFor(c)) {
		return zero, false, errors.New("invalid checkpoint collect lookup binding")
	}
	if !out.Found {
		return zero, false, nil
	}
	return *out.Result, true, nil
}
