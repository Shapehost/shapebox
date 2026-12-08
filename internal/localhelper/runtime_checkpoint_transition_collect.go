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

type transitionCollectManager interface {
	CollectTransitionCheckpoint(context.Context, hostruntime.TransitionCollectCommand) (hostruntime.TransitionCollectResult, error)
	LookupTransitionCheckpointCollect(context.Context, hostruntime.TransitionCollectCommand) (hostruntime.TransitionCollectResult, bool, error)
}
type TransitionCollectRequest struct {
	Execution hostruntime.TransitionCollectExecution `json:"execution"`
	Grant     executiongrant.Grant                   `json:"grant"`
}

func (h *runtimeHandler) serveTransitionCollect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid transition request", 400)
		return
	}
	m, ok := h.manager.(transitionCollectManager)
	if !ok {
		http.Error(w, "transition unavailable", 409)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	decode := func(v any) bool { return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF }
	node := func(c hostruntime.TransitionCollectCommand) bool {
		return c.Resume.Command.Manifest.Source.NodeID == h.trust.NodeID && h.historicalGenerationAllowed(c.Resume.Command.Identity.NodeGenerationSHA256)
	}
	write := func(v any) { w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(v) }
	if r.URL.Path == checkpointPrefix+"transition-collect-lookup" {
		var c hostruntime.TransitionCollectCommand
		if !decode(&c) || !c.Valid() {
			http.Error(w, "invalid transition command", 400)
			return
		}
		if !node(c) {
			http.Error(w, "foreign transition command", 403)
			return
		}
		result, found, e := m.LookupTransitionCheckpointCollect(r.Context(), c)
		if e != nil || found && !result.ValidFor(c) {
			http.Error(w, "transition lookup unavailable", 409)
			return
		}
		out := checkpointLookup[hostruntime.TransitionCollectResult]{Version: 1, CommandSHA256: c.SHA256(), Found: found}
		if found {
			out.Result = &result
		}
		write(out)
		return
	}
	var in TransitionCollectRequest
	if !decode(&in) || !in.Execution.Valid() {
		http.Error(w, "invalid transition execution", 400)
		return
	}
	x := in.Execution
	c := x.Command
	authorityAt := func(at time.Time) error {
		return executiongrant.VerifyCheckpointFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.CheckpointTransitionCollectScope, x.SHA256(), c.Resume.Command.Manifest.Source.NodeID, c.Resume.Command.Identity.NodeGenerationSHA256, c.OperationID, at)
	}
	now := time.Now().UTC()
	if !node(c) || authorityAt(now) != nil || now.Before(x.IssuedAt) || !now.Before(x.ExpiresAt) || x.ExpiresAt.After(in.Grant.Payload.ExpiresAt) {
		http.Error(w, "invalid transition authority", 403)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), x.ExpiresAt)
	defer cancel()
	result, e := m.CollectTransitionCheckpoint(ctx, c)
	// CKP-18: a returned receipt is already durable. Bind it to the grant at
	// its own completion time, inside the execution window (AcceptsResult
	// bounds it by the execution's own issue and expiry), not at the time
	// this response is built.
	if e != nil || !x.AcceptsResult(result) || !receiptWithinGrant(in.Grant, result.CompletedAt, x.ExpiresAt) || authorityAt(result.CompletedAt) != nil {
		http.Error(w, "transition execution unavailable; use exact receipt lookup", 409)
		return
	}
	write(result)
}
func CollectTransitionCheckpoint(ctx context.Context, socket string, x hostruntime.TransitionCollectExecution, g executiongrant.Grant) (hostruntime.TransitionCollectResult, error) {
	var out hostruntime.TransitionCollectResult
	if !x.Valid() {
		return out, hostruntime.ErrInvalid
	}
	e := checkpointRequest(ctx, socket, "transition-collect", TransitionCollectRequest{x, g}, &out)
	if e == nil && !x.AcceptsResult(out) {
		e = hostruntime.ErrInvalid
	}
	return out, e
}
func LookupTransitionCheckpointCollect(ctx context.Context, socket string, c hostruntime.TransitionCollectCommand) (hostruntime.TransitionCollectResult, bool, error) {
	var zero hostruntime.TransitionCollectResult
	var out checkpointLookup[hostruntime.TransitionCollectResult]
	if !c.Valid() {
		return zero, false, hostruntime.ErrInvalid
	}
	e := checkpointRequest(ctx, socket, "transition-collect-lookup", c, &out)
	if e != nil {
		return zero, false, e
	}
	if out.Version != 1 || out.CommandSHA256 != c.SHA256() || out.Found != (out.Result != nil) || out.Found && !out.Result.ValidFor(c) {
		return zero, false, hostruntime.ErrInvalid
	}
	if out.Found {
		return *out.Result, true, nil
	}
	return zero, false, nil
}
