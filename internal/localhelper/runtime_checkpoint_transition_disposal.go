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

type checkpointTransitionDisposalManager interface {
	PrepareTransitionDisposal(context.Context, hostruntime.TransitionDisposalPreparationRequest) (hostruntime.TransitionDisposalPreparation, error)
	DisposeTransitionCopy(context.Context, hostruntime.TransitionDisposalExecution) (hostruntime.TransitionDisposalResult, error)
	LookupTransitionDisposal(context.Context, hostruntime.TransitionDisposalCommand) (hostruntime.TransitionDisposalResult, bool, error)
}
type checkpointTransitionDisposalPrepareRequest struct {
	Request hostruntime.TransitionDisposalPreparationRequest `json:"request"`
	Grant   executiongrant.Grant                             `json:"grant"`
}
type checkpointTransitionDisposalExecuteRequest struct {
	Execution hostruntime.TransitionDisposalExecution `json:"execution"`
	Grant     executiongrant.Grant                    `json:"grant"`
}
type checkpointTransitionDisposalLookupRequest struct {
	Command hostruntime.TransitionDisposalCommand `json:"command"`
}

func (h *runtimeHandler) serveTransitionDisposal(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid transition recovery request", 400)
		return
	}
	manager, ok := h.manager.(checkpointTransitionDisposalManager)
	if !ok {
		http.Error(w, "transition recovery unavailable", 409)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	decode := func(v any) bool { return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF }
	verifyAt := func(c hostruntime.TransitionDisposalCommand, g executiongrant.Grant, scope, hash string, at time.Time) error {
		if c.Retirement.Command.Resume.Manifest.Source.NodeID != h.trust.NodeID || !h.historicalGenerationAllowed(c.Retirement.Command.Resume.Identity.NodeGenerationSHA256) {
			return executiongrant.ErrInvalid
		}
		return executiongrant.VerifyCheckpointFor(h.trust.verifierFor(g), g, scope, hash, h.trust.NodeID, c.Retirement.Command.Resume.Identity.NodeGenerationSHA256, c.OperationID, at)
	}
	verify := func(c hostruntime.TransitionDisposalCommand, g executiongrant.Grant, scope, hash string) error {
		return verifyAt(c, g, scope, hash, time.Now().UTC())
	}
	write := func(v any) { w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(v) }
	switch r.URL.Path {
	case checkpointPrefix + "transition-disposal-lookup":
		var in checkpointTransitionDisposalLookupRequest
		if !decode(&in) || !in.Command.Valid() {
			http.Error(w, "invalid transition recovery command", 400)
			return
		}
		if in.Command.Retirement.Command.Resume.Manifest.Source.NodeID != h.trust.NodeID || !h.historicalGenerationAllowed(in.Command.Retirement.Command.Resume.Identity.NodeGenerationSHA256) {
			http.Error(w, "invalid transition recovery node", 403)
			return
		}
		result, found, e := manager.LookupTransitionDisposal(r.Context(), in.Command)
		if e != nil || found && !result.ValidFor(in.Command) {
			http.Error(w, "transition recovery lookup unavailable", 409)
			return
		}
		out := checkpointLookup[hostruntime.TransitionDisposalResult]{Version: 1, CommandSHA256: in.Command.SHA256(), Found: found}
		if found {
			out.Result = &result
		}
		write(out)
	case checkpointPrefix + "transition-disposal-prepare":
		var in checkpointTransitionDisposalPrepareRequest
		if !decode(&in) || !in.Request.ValidAt(time.Now().UTC()) {
			http.Error(w, "invalid transition recovery preparation", 400)
			return
		}
		q := in.Request
		authority := func() error {
			return verify(q.Command, in.Grant, executiongrant.CheckpointTransitionDisposalPrepareScope, q.SHA256())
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
		result, e := manager.PrepareTransitionDisposal(ctx, q)
		if e != nil || !result.ValidFor(q.Command) || result.RequestSHA256 != q.SHA256() || !result.ExpiresAt.Equal(q.ExpiresAt) || result.PreparedAt.Before(q.IssuedAt) || !time.Now().Before(result.ExpiresAt) || authority() != nil {
			http.Error(w, "preparation unavailable", 409)
			return
		}
		write(result)
	case checkpointPrefix + "transition-disposal":
		var in checkpointTransitionDisposalExecuteRequest
		if !decode(&in) || !in.Execution.Valid() {
			http.Error(w, "invalid transition recovery execution", 400)
			return
		}
		q := in.Execution
		entered := time.Now().UTC()
		authorityAt := func(at time.Time) error {
			return verifyAt(q.Command, in.Grant, executiongrant.CheckpointTransitionDisposalScope, q.SHA256(), at)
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
		result, e := manager.DisposeTransitionCopy(ctx, q)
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

func PrepareTransitionDisposal(ctx context.Context, socket string, q hostruntime.TransitionDisposalPreparationRequest, g executiongrant.Grant) (hostruntime.TransitionDisposalPreparation, error) {
	var out hostruntime.TransitionDisposalPreparation
	if !q.ValidAt(time.Now().UTC()) {
		return out, hostruntime.ErrInvalid
	}
	raw, err := json.Marshal(checkpointTransitionDisposalPrepareRequest{q, g})
	if err != nil {
		return out, err
	}
	// Preparation hashes and flushes retained payloads. Its signed deadline,
	// not the ordinary 95-second mutation transport bound, limits this call.
	ctx, cancel := context.WithDeadline(ctx, q.ExpiresAt)
	defer cancel()
	err = helperRequest(ctx, socket, 0, executiongrant.CheckpointResumeRetirementPrepareMaxLifetime, http.MethodPost, checkpointPrefix+"transition-disposal-prepare", bytes.NewReader(raw), &out)
	if err == nil && (!out.ValidFor(q.Command) || out.RequestSHA256 != q.SHA256() || !out.ExpiresAt.Equal(q.ExpiresAt) || out.PreparedAt.Before(q.IssuedAt) || !time.Now().Before(out.ExpiresAt)) {
		err = hostruntime.ErrInvalid
	}
	return out, err
}
func DisposeTransitionCopy(ctx context.Context, socket string, q hostruntime.TransitionDisposalExecution, g executiongrant.Grant) (hostruntime.TransitionDisposalResult, error) {
	var out hostruntime.TransitionDisposalResult
	if !q.Valid() {
		return out, hostruntime.ErrInvalid
	}
	err := checkpointRequest(ctx, socket, "transition-disposal", checkpointTransitionDisposalExecuteRequest{q, g}, &out)
	if err == nil && (!q.AcceptsResult(out)) {
		err = hostruntime.ErrInvalid
	}
	return out, err
}
func LookupTransitionDisposal(ctx context.Context, socket string, q hostruntime.TransitionDisposalCommand) (hostruntime.TransitionDisposalResult, bool, error) {
	var out checkpointLookup[hostruntime.TransitionDisposalResult]
	var zero hostruntime.TransitionDisposalResult
	if !q.Valid() {
		return zero, false, hostruntime.ErrInvalid
	}
	err := checkpointRequest(ctx, socket, "transition-disposal-lookup", checkpointTransitionDisposalLookupRequest{q}, &out)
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
