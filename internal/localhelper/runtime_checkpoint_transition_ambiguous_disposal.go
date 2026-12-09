package localhelper

import (
	"bytes"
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

type checkpointTransitionAmbiguousDisposalManager interface {
	PrepareTransitionAmbiguousDisposal(context.Context, hostruntime.TransitionAmbiguousDisposalPreparationRequest, string) (hostruntime.TransitionAmbiguousDisposalPreparation, error)
	DisposeTransitionAmbiguousCopy(context.Context, hostruntime.TransitionAmbiguousDisposalExecution) (hostruntime.TransitionAmbiguousDisposalResult, error)
	LookupTransitionAmbiguousDisposal(context.Context, hostruntime.TransitionAmbiguousDisposalCommand) (hostruntime.TransitionAmbiguousDisposalResult, bool, error)
}
type checkpointTransitionAmbiguousDisposalPrepareRequest struct {
	Request hostruntime.TransitionAmbiguousDisposalPreparationRequest `json:"request"`
	Grant   executiongrant.Grant                                      `json:"grant"`
}
type checkpointTransitionAmbiguousDisposalExecuteRequest struct {
	Execution hostruntime.TransitionAmbiguousDisposalExecution `json:"execution"`
	Grant     executiongrant.Grant                             `json:"grant"`
}
type checkpointTransitionAmbiguousDisposalLookupRequest struct {
	Command hostruntime.TransitionAmbiguousDisposalCommand `json:"command"`
}

func (h *runtimeHandler) serveTransitionAmbiguousDisposal(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid transition recovery request", 400)
		return
	}
	manager, ok := h.manager.(checkpointTransitionAmbiguousDisposalManager)
	if !ok {
		http.Error(w, "transition recovery unavailable", 409)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	decode := func(v any) bool { return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF }
	verifyAt := func(c hostruntime.TransitionAmbiguousDisposalCommand, g executiongrant.Grant, scope, hash string, at time.Time) error {
		if c.Retirement.Command.Execution.Request.Command.Manifest.Source.NodeID != h.trust.NodeID || !h.historicalGenerationAllowed(c.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256) {
			return executiongrant.ErrInvalid
		}
		return executiongrant.VerifyCheckpointFor(h.trust.verifierFor(g), g, scope, hash, h.trust.NodeID, c.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256, c.OperationID, at)
	}
	verify := func(c hostruntime.TransitionAmbiguousDisposalCommand, g executiongrant.Grant, scope, hash string) error {
		return verifyAt(c, g, scope, hash, time.Now().UTC())
	}
	write := func(v any) { w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(v) }
	switch r.URL.Path {
	case checkpointPrefix + "transition-ambiguous-disposal-lookup":
		var in checkpointTransitionAmbiguousDisposalLookupRequest
		if !decode(&in) || !in.Command.Valid() {
			http.Error(w, "invalid transition recovery command", 400)
			return
		}
		if in.Command.Retirement.Command.Execution.Request.Command.Manifest.Source.NodeID != h.trust.NodeID || !h.historicalGenerationAllowed(in.Command.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256) {
			http.Error(w, "invalid transition recovery node", 403)
			return
		}
		result, found, e := manager.LookupTransitionAmbiguousDisposal(r.Context(), in.Command)
		if e != nil || found && !result.ValidFor(in.Command) {
			http.Error(w, "transition recovery lookup unavailable", 409)
			return
		}
		out := checkpointLookup[hostruntime.TransitionAmbiguousDisposalResult]{Version: 1, CommandSHA256: in.Command.SHA256(), Found: found}
		if found {
			out.Result = &result
		}
		write(out)
	case checkpointPrefix + "transition-ambiguous-disposal-prepare":
		var in checkpointTransitionAmbiguousDisposalPrepareRequest
		if !decode(&in) || !in.Request.ValidAt(time.Now().UTC()) {
			http.Error(w, "invalid transition recovery preparation", 400)
			return
		}
		q := in.Request
		authority := func() error {
			return verify(q.Command, in.Grant, executiongrant.CheckpointTransitionAmbiguousDisposalPrepareScope, q.SHA256())
		}
		if authority() != nil || q.ExpiresAt.After(in.Grant.Payload.ExpiresAt) {
			http.Error(w, "invalid preparation authority", 403)
			return
		}
		// Only preparation may outlive the server's ordinary write timeout.
		// Its signed expiry still bounds the handler and response connection.
		if e := http.NewResponseController(w).SetWriteDeadline(q.ExpiresAt); e != nil && !errors.Is(e, http.ErrNotSupported) {
			http.Error(w, "preparation deadline unavailable", 409)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), q.ExpiresAt)
		defer cancel()
		result, e := manager.PrepareTransitionAmbiguousDisposal(ctx, q, h.trust.verifierFor(in.Grant))
		if e != nil || !result.ValidFor(q.Command) || result.RequestSHA256 != q.SHA256() || !result.ExpiresAt.Equal(q.ExpiresAt) || result.PreparedAt.Before(q.IssuedAt) || !time.Now().Before(result.ExpiresAt) || authority() != nil {
			http.Error(w, "preparation unavailable", 409)
			return
		}
		write(result)
	case checkpointPrefix + "transition-ambiguous-disposal":
		var in checkpointTransitionAmbiguousDisposalExecuteRequest
		if !decode(&in) || !in.Execution.Valid() {
			http.Error(w, "invalid transition recovery execution", 400)
			return
		}
		q := in.Execution
		entered := time.Now().UTC()
		authorityAt := func(at time.Time) error {
			return verifyAt(q.Command, in.Grant, executiongrant.CheckpointTransitionAmbiguousDisposalScope, q.SHA256(), at)
		}
		if authorityAt(entered) != nil || !entered.Before(q.Preparation.ExpiresAt) {
			http.Error(w, "invalid transition recovery authority", 403)
			return
		}
		until := in.Grant.Payload.ExpiresAt
		if q.Preparation.ExpiresAt.Before(until) {
			until = q.Preparation.ExpiresAt
		}
		ctx, cancel := context.WithDeadline(r.Context(), until)
		defer cancel()
		result, e := manager.DisposeTransitionAmbiguousCopy(ctx, q)
		// CKP-18: a returned receipt is already durable. Bind it to the grant
		// at its own completion time, inside the execution window, not at the
		// time this response is built.
		// A replayed existing receipt ran under an earlier grant; nothing ran
		// under this one, whose authority was decided at entry.
		replay := q.Preparation.ExistingResultSHA256 != ""
		at := result.CompletedAt
		if replay {
			at = entered
		}
		if e != nil || !q.AcceptsResult(result) || !replay && !receiptWithinGrant(in.Grant, result.CompletedAt, until) || authorityAt(at) != nil {
			http.Error(w, "transition recovery unavailable", 409)
			return
		}
		write(result)
	default:
		http.Error(w, "not found", 404)
	}
}

func PrepareTransitionAmbiguousDisposal(ctx context.Context, socket string, q hostruntime.TransitionAmbiguousDisposalPreparationRequest, g executiongrant.Grant) (hostruntime.TransitionAmbiguousDisposalPreparation, error) {
	var out hostruntime.TransitionAmbiguousDisposalPreparation
	if !q.ValidAt(time.Now().UTC()) {
		return out, hostruntime.ErrInvalid
	}
	raw, err := json.Marshal(checkpointTransitionAmbiguousDisposalPrepareRequest{q, g})
	if err != nil {
		return out, err
	}
	// Preparation hashes and flushes retained payloads. Its signed deadline,
	// not the ordinary 95-second mutation transport bound, limits this call.
	ctx, cancel := context.WithDeadline(ctx, q.ExpiresAt)
	defer cancel()
	err = helperRequest(ctx, socket, 0, executiongrant.CheckpointResumeRetirementPrepareMaxLifetime, http.MethodPost, checkpointPrefix+"transition-ambiguous-disposal-prepare", bytes.NewReader(raw), &out)
	if err == nil && (!out.ValidFor(q.Command) || out.RequestSHA256 != q.SHA256() || !out.ExpiresAt.Equal(q.ExpiresAt) || out.PreparedAt.Before(q.IssuedAt) || !time.Now().Before(out.ExpiresAt)) {
		err = hostruntime.ErrInvalid
	}
	return out, err
}
func DisposeTransitionAmbiguousCopy(ctx context.Context, socket string, q hostruntime.TransitionAmbiguousDisposalExecution, g executiongrant.Grant) (hostruntime.TransitionAmbiguousDisposalResult, error) {
	var out hostruntime.TransitionAmbiguousDisposalResult
	if !q.Valid() {
		return out, hostruntime.ErrInvalid
	}
	err := checkpointRequest(ctx, socket, "transition-ambiguous-disposal", checkpointTransitionAmbiguousDisposalExecuteRequest{q, g}, &out)
	if err == nil && (!q.AcceptsResult(out)) {
		err = hostruntime.ErrInvalid
	}
	return out, err
}
func LookupTransitionAmbiguousDisposal(ctx context.Context, socket string, q hostruntime.TransitionAmbiguousDisposalCommand) (hostruntime.TransitionAmbiguousDisposalResult, bool, error) {
	var out checkpointLookup[hostruntime.TransitionAmbiguousDisposalResult]
	var zero hostruntime.TransitionAmbiguousDisposalResult
	if !q.Valid() {
		return zero, false, hostruntime.ErrInvalid
	}
	err := checkpointRequest(ctx, socket, "transition-ambiguous-disposal-lookup", checkpointTransitionAmbiguousDisposalLookupRequest{q}, &out)
	if err != nil {
		return zero, false, err
	}
	if out.Version != 1 || out.CommandSHA256 != q.SHA256() || out.Found != (out.Result != nil) || out.Found && !out.Result.ValidFor(q) {
		return zero, false, hostruntime.ErrInvalid
	}
	if out.Found {
		return *out.Result, true, nil
	}
	return zero, false, nil
}
