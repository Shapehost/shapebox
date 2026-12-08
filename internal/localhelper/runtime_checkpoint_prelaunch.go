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

type runtimeCheckpointPrelaunch interface {
	ProbeCheckpointResumeRefusal(context.Context, hostruntime.CheckpointResumeRefusalProbe) (hostruntime.CheckpointResumeRefusalResult, error)
	AbortCheckpointReceipt(context.Context, hostruntime.CheckpointAbortCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointAbortResult], error)
	LookupCheckpointAbort(context.Context, hostruntime.CheckpointAbortCommand) (hostruntime.CheckpointAbortResult, bool, error)
}
type checkpointRefusalRequest struct {
	Probe hostruntime.CheckpointResumeRefusalProbe `json:"probe"`
	Grant executiongrant.Grant                     `json:"grant"`
}
type checkpointAbortRequest struct {
	Command hostruntime.CheckpointAbortCommand `json:"command"`
	Grant   executiongrant.Grant               `json:"grant"`
}

func (h *runtimeHandler) serveCheckpointPrelaunch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid checkpoint request", 400)
		return
	}
	manager, ok := h.manager.(runtimeCheckpointPrelaunch)
	if !ok {
		http.Error(w, "checkpoint unavailable", 409)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	decode := func(v any) bool { return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF }
	verifyAt := func(g executiongrant.Grant, scope, hash, node, gen, op string, at time.Time) bool {
		return node == h.trust.NodeID && executiongrant.VerifyCheckpointFor(h.trust.verifierFor(g), g, scope, hash, node, gen, op, at) == nil
	}
	verify := func(g executiongrant.Grant, scope, hash, node, gen, op string) bool {
		return verifyAt(g, scope, hash, node, gen, op, time.Now().UTC())
	}
	if r.URL.Path == checkpointPrefix+"refusal-probe" {
		var in checkpointRefusalRequest
		if !decode(&in) || !in.Probe.ValidAt(time.Now().UTC()) {
			http.Error(w, "invalid probe", 400)
			return
		}
		q := in.Probe
		c := q.Resume
		authorized := func() bool {
			return q.ValidAt(time.Now().UTC()) && !in.Grant.Payload.ExpiresAt.After(q.ExpiresAt) && verify(in.Grant, executiongrant.CheckpointResumeRefusalProbeScope, q.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID)
		}
		if !authorized() {
			http.Error(w, "invalid probe authority", 403)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
		defer cancel()
		out, e := manager.ProbeCheckpointResumeRefusal(ctx, q)
		if e != nil || !out.ValidFor(q) || !authorized() {
			http.Error(w, "probe unavailable", 409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
		return
	}
	var in checkpointAbortRequest
	if !decode(&in) || !in.Command.Valid() {
		http.Error(w, "invalid abort", 400)
		return
	}
	c := in.Command
	if r.URL.Path == checkpointPrefix+"abort-lookup" {
		out, found, e := manager.LookupCheckpointAbort(r.Context(), c)
		if e != nil || found && !out.ValidFor(c) {
			http.Error(w, "abort lookup unavailable", 409)
			return
		}
		reply := checkpointLookup[hostruntime.CheckpointAbortResult]{Version: 1, CommandSHA256: c.SHA256(), Found: found}
		if found {
			reply.Result = &out
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reply)
		return
	}
	authorizedAt := func(at time.Time) bool {
		return verifyAt(in.Grant, executiongrant.CheckpointAbortScope, c.SHA256(), c.Resume.Manifest.Source.NodeID, c.Resume.Identity.NodeGenerationSHA256, c.OperationID, at)
	}
	entered := time.Now().UTC()
	if !authorizedAt(entered) {
		http.Error(w, "invalid abort authority", 403)
		return
	}
	until := in.Grant.Payload.ExpiresAt
	ctx, cancel := context.WithDeadline(r.Context(), until)
	defer cancel()
	out, e := manager.AbortCheckpointReceipt(ctx, c)
	// CKP-18/CKP-100: a returned receipt is already durable. A fresh one binds
	// the grant at its own completion time, inside the grant; a replay of this
	// helper's own receipt for the command binds at entry.
	at, ok := executedReceiptAt(out, in.Grant, out.Result.CompletedAt, entered, until)
	if e != nil || !out.Result.ValidFor(c) || !ok || !authorizedAt(at) {
		http.Error(w, "abort unavailable", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out.Result)
}
func RuntimeCheckpointRefusalProbe(ctx context.Context, socket string, q hostruntime.CheckpointResumeRefusalProbe, g executiongrant.Grant) (hostruntime.CheckpointResumeRefusalResult, error) {
	var out hostruntime.CheckpointResumeRefusalResult
	if !q.ValidAt(time.Now().UTC()) {
		return out, hostruntime.ErrInvalid
	}
	err := checkpointRequest(ctx, socket, "refusal-probe", checkpointRefusalRequest{q, g}, &out)
	if err == nil && !out.ValidFor(q) {
		err = hostruntime.ErrInvalid
	}
	return out, err
}
func RuntimeCheckpointAbort(ctx context.Context, socket string, c hostruntime.CheckpointAbortCommand, g executiongrant.Grant) (hostruntime.CheckpointAbortResult, error) {
	var out hostruntime.CheckpointAbortResult
	if !c.Valid() {
		return out, hostruntime.ErrInvalid
	}
	err := checkpointRequest(ctx, socket, "abort", checkpointAbortRequest{c, g}, &out)
	if err == nil && !out.ValidFor(c) {
		err = hostruntime.ErrInvalid
	}
	return out, err
}
func RuntimeCheckpointAbortLookup(ctx context.Context, socket string, c hostruntime.CheckpointAbortCommand) (hostruntime.CheckpointAbortResult, bool, error) {
	var z hostruntime.CheckpointAbortResult
	var out checkpointLookup[hostruntime.CheckpointAbortResult]
	if !c.Valid() {
		return z, false, hostruntime.ErrInvalid
	}
	err := checkpointRequest(ctx, socket, "abort-lookup", checkpointAbortRequest{Command: c}, &out)
	if err != nil {
		return z, false, err
	}
	if out.Version != 1 || out.CommandSHA256 != c.SHA256() || out.Found != (out.Result != nil) || out.Found && !out.Result.ValidFor(c) {
		return z, false, hostruntime.ErrInvalid
	}
	if out.Found {
		return *out.Result, true, nil
	}
	return z, false, nil
}
