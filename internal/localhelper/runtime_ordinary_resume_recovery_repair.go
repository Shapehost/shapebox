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

type ordinaryResumeRecoveryRepairer interface {
	PrepareOrdinaryResumeRecoveryRepair(context.Context, hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest, string) (hostruntime.OrdinaryResumeRecoveryRepairPreparation, error)
	ExecuteOrdinaryResumeRecoveryRepair(context.Context, hostruntime.OrdinaryResumeRecoveryRepairExecution) (hostruntime.OrdinaryResumeRecoveryRepairResult, error)
	LookupOrdinaryResumeRecoveryRepair(context.Context, hostruntime.OrdinaryResumeRecoveryRepairCommand) (hostruntime.OrdinaryResumeRecoveryRepairResult, bool, error)
}
type ordinaryResumeRecoveryRepairPrepareRequest struct {
	Request hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest `json:"request"`
	Grant   executiongrant.Grant                                       `json:"grant"`
}
type ordinaryResumeRecoveryRepairExecuteRequest struct {
	Execution hostruntime.OrdinaryResumeRecoveryRepairExecution `json:"execution"`
	Grant     executiongrant.Grant                              `json:"grant"`
}
type ordinaryResumeRecoveryRepairLookupRequest struct {
	Command hostruntime.OrdinaryResumeRecoveryRepairCommand `json:"command"`
}

func (h *runtimeHandler) serveOrdinaryResumeRecoveryRepair(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid ordinary recovery request", 400)
		return
	}
	manager, ok := h.manager.(ordinaryResumeRecoveryRepairer)
	if !ok {
		http.Error(w, "ordinary recovery unavailable", 409)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	decode := func(v any) bool { return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF }
	verifyAt := func(c hostruntime.OrdinaryResumeRecoveryRepairCommand, g executiongrant.Grant, scope, hash string, at time.Time) error {
		if c.Command.Resume.Manifest.Source.NodeID != h.trust.NodeID || !h.historicalGenerationAllowed(c.Command.Resume.Identity.NodeGenerationSHA256) {
			return executiongrant.ErrInvalid
		}
		return executiongrant.VerifyCheckpointFor(h.trust.PublicKey, g, scope, hash, h.trust.NodeID, c.Command.Resume.Identity.NodeGenerationSHA256, c.RepairID, at)
	}
	verify := func(c hostruntime.OrdinaryResumeRecoveryRepairCommand, g executiongrant.Grant, scope, hash string) error {
		return verifyAt(c, g, scope, hash, time.Now().UTC())
	}
	write := func(v any) { w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(v) }
	switch r.URL.Path {
	case checkpointPrefix + "ordinary-resume-recovery-repair-lookup":
		var in ordinaryResumeRecoveryRepairLookupRequest
		if !decode(&in) || !in.Command.Valid() {
			http.Error(w, "invalid ordinary recovery command", 400)
			return
		}
		if in.Command.Command.Resume.Manifest.Source.NodeID != h.trust.NodeID || !h.historicalGenerationAllowed(in.Command.Command.Resume.Identity.NodeGenerationSHA256) {
			http.Error(w, "invalid ordinary recovery node", 403)
			return
		}
		result, found, e := manager.LookupOrdinaryResumeRecoveryRepair(r.Context(), in.Command)
		if e != nil || found && !result.ValidFor(in.Command) {
			http.Error(w, "ordinary recovery lookup unavailable", 409)
			return
		}
		out := checkpointLookup[hostruntime.OrdinaryResumeRecoveryRepairResult]{Version: 1, CommandSHA256: in.Command.SHA256(), Found: found}
		if found {
			out.Result = &result
		}
		write(out)
	case checkpointPrefix + "ordinary-resume-recovery-repair-prepare":
		var in ordinaryResumeRecoveryRepairPrepareRequest
		if !decode(&in) || !in.Request.ValidAt(time.Now().UTC()) {
			http.Error(w, "invalid ordinary recovery preparation", 400)
			return
		}
		q := in.Request
		authority := func() error {
			return verify(q.Repair, in.Grant, executiongrant.OrdinaryResumeRecoveryRepairPrepareScope, q.SHA256())
		}
		if authority() != nil || q.Request.ExpiresAt.After(in.Grant.Payload.ExpiresAt) {
			http.Error(w, "invalid preparation authority", 403)
			return
		}
		// Only preparation may outlive the server's ordinary write timeout.
		// Its signed expiry still bounds the handler and response connection.
		if e := http.NewResponseController(w).SetWriteDeadline(q.Request.ExpiresAt); e != nil && !errors.Is(e, http.ErrNotSupported) {
			http.Error(w, "preparation deadline unavailable", 409)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), q.Request.ExpiresAt)
		defer cancel()
		result, e := manager.PrepareOrdinaryResumeRecoveryRepair(ctx, q, h.trust.PublicKey)
		if e != nil || !result.ValidFor(q.Repair) || result.RequestSHA256 != q.SHA256() || !result.Preparation.ExpiresAt.Equal(q.Request.ExpiresAt) || result.Preparation.PreparedAt.Before(q.Request.IssuedAt) || !time.Now().Before(result.Preparation.ExpiresAt) || authority() != nil {
			http.Error(w, "preparation unavailable", 409)
			return
		}
		write(result)
	case checkpointPrefix + "ordinary-resume-recovery-repair":
		var in ordinaryResumeRecoveryRepairExecuteRequest
		if !decode(&in) || !in.Execution.Valid() {
			http.Error(w, "invalid ordinary recovery execution", 400)
			return
		}
		q := in.Execution
		authority := func() error {
			return verify(q.Repair, in.Grant, executiongrant.OrdinaryResumeRecoveryRepairScope, q.SHA256())
		}
		committed := func(at time.Time) error {
			return verifyAt(q.Repair, in.Grant, executiongrant.OrdinaryResumeRecoveryRepairScope, q.SHA256(), at)
		}
		if authority() != nil || !time.Now().Before(q.Preparation.Preparation.ExpiresAt) {
			http.Error(w, "invalid ordinary recovery authority", 403)
			return
		}
		until := in.Grant.Payload.ExpiresAt
		if q.Preparation.Preparation.ExpiresAt.Before(until) {
			until = q.Preparation.Preparation.ExpiresAt
		}
		ctx, cancel := context.WithDeadline(r.Context(), until)
		defer cancel()
		if h.historicalGeneration == "" && h.transitionContext != nil {
			ctx = h.transitionContext(ctx)
		}
		result, e := manager.ExecuteOrdinaryResumeRecoveryRepair(ctx, q)
		// A committed result is judged at its own completion time, not when the
		// response is written; the deadline was enforced before and during work.
		if e != nil || !q.AcceptsResult(result) || result.Recovery.CompletedAt.Before(in.Grant.Payload.IssuedAt) || !result.Recovery.CompletedAt.Before(until) || !committedResultAuthorized(in.Grant, result.Recovery.CompletedAt, until, committed) {
			http.Error(w, "ordinary recovery unavailable", 409)
			return
		}
		write(result)
	default:
		http.Error(w, "not found", 404)
	}
}

func PrepareOrdinaryResumeRecoveryRepair(ctx context.Context, socket string, q hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest, g executiongrant.Grant) (hostruntime.OrdinaryResumeRecoveryRepairPreparation, error) {
	var out hostruntime.OrdinaryResumeRecoveryRepairPreparation
	if !q.ValidAt(time.Now().UTC()) {
		return out, hostruntime.ErrInvalid
	}
	raw, err := json.Marshal(ordinaryResumeRecoveryRepairPrepareRequest{q, g})
	if err != nil {
		return out, err
	}
	// Preparation hashes and flushes retained payloads. Its signed deadline,
	// not the ordinary 95-second mutation transport bound, limits this call.
	ctx, cancel := context.WithDeadline(ctx, q.Request.ExpiresAt)
	defer cancel()
	err = helperRequest(ctx, socket, 0, executiongrant.OrdinaryResumeRecoveryPrepareMaxLifetime, http.MethodPost, checkpointPrefix+"ordinary-resume-recovery-repair-prepare", bytes.NewReader(raw), &out)
	if err == nil && (!out.ValidFor(q.Repair) || out.RequestSHA256 != q.SHA256() || !out.Preparation.ExpiresAt.Equal(q.Request.ExpiresAt) || out.Preparation.PreparedAt.Before(q.Request.IssuedAt) || !time.Now().Before(out.Preparation.ExpiresAt)) {
		err = hostruntime.ErrInvalid
	}
	return out, err
}
func ExecuteOrdinaryResumeRecoveryRepair(ctx context.Context, socket string, q hostruntime.OrdinaryResumeRecoveryRepairExecution, g executiongrant.Grant) (hostruntime.OrdinaryResumeRecoveryRepairResult, error) {
	var out hostruntime.OrdinaryResumeRecoveryRepairResult
	if !q.Valid() {
		return out, hostruntime.ErrInvalid
	}
	err := checkpointRequest(ctx, socket, "ordinary-resume-recovery-repair", ordinaryResumeRecoveryRepairExecuteRequest{q, g}, &out)
	if err == nil && (!q.AcceptsResult(out)) {
		err = hostruntime.ErrInvalid
	}
	return out, err
}
func LookupOrdinaryResumeRecoveryRepair(ctx context.Context, socket string, q hostruntime.OrdinaryResumeRecoveryRepairCommand) (hostruntime.OrdinaryResumeRecoveryRepairResult, bool, error) {
	var out checkpointLookup[hostruntime.OrdinaryResumeRecoveryRepairResult]
	var zero hostruntime.OrdinaryResumeRecoveryRepairResult
	if !q.Valid() {
		return zero, false, hostruntime.ErrInvalid
	}
	err := checkpointRequest(ctx, socket, "ordinary-resume-recovery-repair-lookup", ordinaryResumeRecoveryRepairLookupRequest{q}, &out)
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
