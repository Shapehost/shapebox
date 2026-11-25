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

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

type ordinaryResumeCleaner interface {
	PrepareOrdinaryResumeCleanup(context.Context, hostruntime.OrdinaryResumeCleanupPreparationRequest) (hostruntime.OrdinaryResumeCleanupPreparation, error)
	ExecuteOrdinaryResumeCleanup(context.Context, hostruntime.OrdinaryResumeCleanupExecution) (hostruntime.OrdinaryResumeCleanupResult, error)
	LookupOrdinaryResumeCleanup(context.Context, hostruntime.OrdinaryResumeCleanupCommand) (hostruntime.OrdinaryResumeCleanupResult, bool, error)
}
type ordinaryResumeCleanupPrepareRequest struct {
	Request hostruntime.OrdinaryResumeCleanupPreparationRequest `json:"request"`
	Grant   executiongrant.Grant                                `json:"grant"`
}
type ordinaryResumeCleanupExecuteRequest struct {
	Execution hostruntime.OrdinaryResumeCleanupExecution `json:"execution"`
	Grant     executiongrant.Grant                       `json:"grant"`
}
type ordinaryResumeCleanupLookupRequest struct {
	Command hostruntime.OrdinaryResumeCleanupCommand `json:"command"`
}

func (h *runtimeHandler) serveOrdinaryResumeCleanup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid ordinary cleanup request", 400)
		return
	}
	manager, ok := h.manager.(ordinaryResumeCleaner)
	if !ok {
		http.Error(w, "ordinary cleanup unavailable", 409)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	decode := func(v any) bool { return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF }
	verifyAt := func(c hostruntime.OrdinaryResumeCleanupCommand, g executiongrant.Grant, scope, hash, operation string, at time.Time) error {
		if c.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID != h.trust.NodeID || !h.historicalGenerationAllowed(c.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256) {
			return executiongrant.ErrInvalid
		}
		if operation == "" {
			operation = c.OperationID
		}
		return executiongrant.VerifyCheckpointFor(h.trust.verifierFor(g), g, scope, hash, h.trust.NodeID, c.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, operation, at)
	}
	verify := func(c hostruntime.OrdinaryResumeCleanupCommand, g executiongrant.Grant, scope, hash, operation string) error {
		return verifyAt(c, g, scope, hash, operation, time.Now().UTC())
	}
	write := func(v any) { w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(v) }
	switch r.URL.Path {
	case checkpointPrefix + "ordinary-resume-cleanup-progress":
		var in ordinaryResumeCleanupLookupRequest
		if !decode(&in) || !in.Command.Valid() {
			http.Error(w, "invalid cleanup progress command", 400)
			return
		}
		if in.Command.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID != h.trust.NodeID || !h.historicalGenerationAllowed(in.Command.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256) {
			http.Error(w, "invalid cleanup node", 403)
			return
		}
		inspector, ok := h.manager.(interface {
			InspectOrdinaryResumeCleanup(context.Context, hostruntime.OrdinaryResumeCleanupCommand) (hostruntime.OrdinaryResumeCleanupProgress, error)
		})
		if !ok {
			http.Error(w, "cleanup progress unavailable", 409)
			return
		}
		progress, e := inspector.InspectOrdinaryResumeCleanup(r.Context(), in.Command)
		if e != nil || !progress.ValidFor(in.Command) {
			http.Error(w, "cleanup progress unavailable", 409)
			return
		}
		write(progress)
	case checkpointPrefix + "ordinary-resume-cleanup-lookup":
		var in ordinaryResumeCleanupLookupRequest
		if !decode(&in) || !in.Command.Valid() {
			http.Error(w, "invalid ordinary cleanup command", 400)
			return
		}
		if in.Command.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID != h.trust.NodeID || !h.historicalGenerationAllowed(in.Command.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256) {
			http.Error(w, "invalid ordinary cleanup node", 403)
			return
		}
		result, found, e := manager.LookupOrdinaryResumeCleanup(r.Context(), in.Command)
		if e != nil || found && !result.ValidFor(in.Command) {
			http.Error(w, "ordinary cleanup lookup unavailable", 409)
			return
		}
		out := checkpointLookup[hostruntime.OrdinaryResumeCleanupResult]{Version: 1, CommandSHA256: in.Command.SHA256(), Found: found}
		if found {
			out.Result = &result
		}
		write(out)
	case checkpointPrefix + "ordinary-resume-cleanup-prepare":
		var in ordinaryResumeCleanupPrepareRequest
		if !decode(&in) || !in.Request.ValidAt(time.Now().UTC()) {
			http.Error(w, "invalid ordinary cleanup preparation", 400)
			return
		}
		q := in.Request
		authority := func() error {
			return verify(q.Command, in.Grant, executiongrant.OrdinaryResumeCleanupPrepareScope, q.SHA256(), q.Repair.OperationID)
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
		result, e := manager.PrepareOrdinaryResumeCleanup(ctx, q)
		if e != nil || !result.ValidFor(q.Command) || result.RequestSHA256 != q.SHA256() || result.Repair != q.Repair || !result.ExpiresAt.Equal(q.ExpiresAt) || result.PreparedAt.Before(q.IssuedAt) || !time.Now().Before(result.ExpiresAt) || authority() != nil {
			http.Error(w, "preparation unavailable", 409)
			return
		}
		write(result)
	case checkpointPrefix + "ordinary-resume-cleanup":
		var in ordinaryResumeCleanupExecuteRequest
		if !decode(&in) || !in.Execution.Valid() {
			http.Error(w, "invalid ordinary cleanup execution", 400)
			return
		}
		q := in.Execution
		authority := func() error {
			return verify(q.Command, in.Grant, executiongrant.OrdinaryResumeCleanupScope, q.SHA256(), q.Preparation.Repair.OperationID)
		}
		if authority() != nil || !time.Now().Before(q.Preparation.ExpiresAt) {
			http.Error(w, "invalid ordinary cleanup authority", 403)
			return
		}
		until := in.Grant.Payload.ExpiresAt
		if q.Preparation.ExpiresAt.Before(until) {
			until = q.Preparation.ExpiresAt
		}
		ctx, cancel := context.WithDeadline(r.Context(), until)
		defer cancel()
		if h.historicalGeneration == "" && h.transitionContext != nil {
			ctx = h.transitionContext(ctx)
		}
		result, e := manager.ExecuteOrdinaryResumeCleanup(ctx, q)
		// CKP-18: a returned receipt is already durable. Bind it to the grant
		// at its own completion time, not at the time this response is built;
		// otherwise a cleanup finished inside the grant is reported as refused
		// when the grant expires while the receipt is being published.
		if e != nil || !q.AcceptsResult(result) || result.CompletedAt.Before(in.Grant.Payload.IssuedAt) || !result.CompletedAt.Before(until) || verifyAt(q.Command, in.Grant, executiongrant.OrdinaryResumeCleanupScope, q.SHA256(), q.Preparation.Repair.OperationID, result.CompletedAt) != nil {
			http.Error(w, "ordinary cleanup unavailable", 409)
			return
		}
		write(result)
	default:
		http.Error(w, "not found", 404)
	}
}

func PrepareOrdinaryResumeCleanup(ctx context.Context, socket string, q hostruntime.OrdinaryResumeCleanupPreparationRequest, g executiongrant.Grant) (hostruntime.OrdinaryResumeCleanupPreparation, error) {
	var out hostruntime.OrdinaryResumeCleanupPreparation
	if !q.ValidAt(time.Now().UTC()) {
		return out, hostruntime.ErrInvalid
	}
	raw, err := json.Marshal(ordinaryResumeCleanupPrepareRequest{q, g})
	if err != nil {
		return out, err
	}
	// Preparation hashes and flushes retained payloads. Its signed deadline,
	// not the ordinary 95-second mutation transport bound, limits this call.
	ctx, cancel := context.WithDeadline(ctx, q.ExpiresAt)
	defer cancel()
	err = helperRequest(ctx, socket, 0, executiongrant.OrdinaryResumeCleanupPrepareMaxLifetime, http.MethodPost, checkpointPrefix+"ordinary-resume-cleanup-prepare", bytes.NewReader(raw), &out)
	if err == nil && (!out.ValidFor(q.Command) || out.RequestSHA256 != q.SHA256() || out.Repair != q.Repair || !out.ExpiresAt.Equal(q.ExpiresAt) || out.PreparedAt.Before(q.IssuedAt) || !time.Now().Before(out.ExpiresAt)) {
		err = hostruntime.ErrInvalid
	}
	return out, err
}
func ExecuteOrdinaryResumeCleanup(ctx context.Context, socket string, q hostruntime.OrdinaryResumeCleanupExecution, g executiongrant.Grant) (hostruntime.OrdinaryResumeCleanupResult, error) {
	var out hostruntime.OrdinaryResumeCleanupResult
	if !q.Valid() {
		return out, hostruntime.ErrInvalid
	}
	err := checkpointRequest(ctx, socket, "ordinary-resume-cleanup", ordinaryResumeCleanupExecuteRequest{q, g}, &out)
	if err == nil && (!q.AcceptsResult(out)) {
		err = hostruntime.ErrInvalid
	}
	return out, err
}
func LookupOrdinaryResumeCleanup(ctx context.Context, socket string, q hostruntime.OrdinaryResumeCleanupCommand) (hostruntime.OrdinaryResumeCleanupResult, bool, error) {
	var out checkpointLookup[hostruntime.OrdinaryResumeCleanupResult]
	var zero hostruntime.OrdinaryResumeCleanupResult
	if !q.Valid() {
		return zero, false, hostruntime.ErrInvalid
	}
	err := checkpointRequest(ctx, socket, "ordinary-resume-cleanup-lookup", ordinaryResumeCleanupLookupRequest{q}, &out)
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

func InspectOrdinaryResumeCleanup(ctx context.Context, socket string, c hostruntime.OrdinaryResumeCleanupCommand) (out hostruntime.OrdinaryResumeCleanupProgress, err error) {
	if !c.Valid() {
		return out, hostruntime.ErrInvalid
	}
	err = checkpointRequest(ctx, socket, "ordinary-resume-cleanup-progress", ordinaryResumeCleanupLookupRequest{c}, &out)
	if err == nil && !out.ValidFor(c) {
		err = hostruntime.ErrInvalid
	}
	return out, err
}
