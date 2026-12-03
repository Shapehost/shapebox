package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"io"
	"mime"
	"net/http"
	"time"
)

type transitionResumeManager interface {
	PrepareTransitionResume(context.Context, hostruntime.TransitionResumePreparationRequest, string, hostruntime.PolicyObserver) (hostruntime.TransitionResumePreparation, error)
	ExecuteTransitionResume(context.Context, hostruntime.TransitionExecutionAuthorization) (hostruntime.TransitionResumeResult, error)
	LookupTransitionResume(context.Context, hostruntime.TransitionResumeCommand, string) (hostruntime.TransitionResumeResult, bool, error)
}
type transitionResumePrepareRequest struct {
	Request hostruntime.TransitionResumePreparationRequest `json:"request"`
	Grant   executiongrant.Grant                           `json:"grant"`
}

func (h *runtimeHandler) transitionCurrent(ctx context.Context, c hostruntime.TransitionResumeCommand) bool {
	return h.transitionStale(ctx, c) == ""
}

// transitionStale names, as a host constant, why c is not for this helper's
// current node generation, or returns "" when it is (CKP-12 cause detail).
func (h *runtimeHandler) transitionStale(ctx context.Context, c hostruntime.TransitionResumeCommand) string {
	switch {
	case h.historicalGeneration != "":
		return "historical generation helper"
	case h.generation == nil:
		return "node generation unavailable"
	case c.Manifest.Source.NodeID != h.trust.NodeID:
		return "foreign node"
	}
	o, e := h.generation(ctx)
	switch {
	case e != nil || !o.Valid():
		return "node generation observation failed"
	case o.SHA256 != c.Identity.NodeGenerationSHA256:
		return "node generation changed"
	case o.Generation.EffectiveRuntimeProfile() != c.Manifest.Resources:
		return "runtime profile changed"
	}
	return ""
}
func (h *runtimeHandler) serveTransitionResume(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid transition request", 400)
		return
	}
	m, ok := h.manager.(transitionResumeManager)
	if !ok {
		http.Error(w, "transition unavailable", 409)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	decode := func(v any) bool { return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF }
	write := func(v any) { w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(v) }
	switch r.URL.Path {
	case checkpointPrefix + "transition-resume-lookup":
		var c hostruntime.TransitionResumeCommand
		if !decode(&c) || !c.Valid() {
			http.Error(w, "invalid transition command", 400)
			return
		}
		if c.Manifest.Source.NodeID != h.trust.NodeID || !h.historicalGenerationAllowed(c.Identity.NodeGenerationSHA256) {
			http.Error(w, "foreign transition command", 403)
			return
		}
		// A read-only lookup carries no grant naming its issuer: accept the
		// committed launch under any trusted key that signed it.
		var result hostruntime.TransitionResumeResult
		var found bool
		var e error
		for _, key := range h.trust.keys() {
			if result, found, e = m.LookupTransitionResume(r.Context(), c, key); e == nil {
				break
			}
		}
		if e != nil || found && !result.ValidFor(c) {
			http.Error(w, "transition lookup unavailable", 409)
			return
		}
		out := checkpointLookup[hostruntime.TransitionResumeResult]{Version: 1, CommandSHA256: c.SHA256(), Found: found}
		if found {
			out.Result = &result
		}
		write(out)
	case checkpointPrefix + "transition-resume-prepare":
		var in transitionResumePrepareRequest
		if !decode(&in) || !in.Request.ValidAt(time.Now().UTC()) {
			http.Error(w, "invalid transition preparation", 400)
			return
		}
		q := in.Request
		c := q.Command
		authority := func() error {
			return executiongrant.VerifyCheckpointFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.CheckpointTransitionPrepareScope, q.SHA256(), c.Manifest.Source.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, time.Now().UTC())
		}
		// The refusal's status and body are unchanged; the optional cause
		// header (CKP-12) names which check refused it. Only a refusal after
		// the grant verified is journaled.
		if h.transitionPolicy == nil || h.transitionContext == nil {
			setFailureCause(w, hostruntime.TransitionRefusalCause("transition_validation", "invalid", "helper transition configuration missing"))
			http.Error(w, "invalid transition authority", 403)
			return
		}
		if authority() != nil {
			setFailureCause(w, hostruntime.TransitionRefusalCause("transition_authority", "permission", "preparation grant refused"))
			http.Error(w, "invalid transition authority", 403)
			return
		}
		if q.ExpiresAt.After(in.Grant.Payload.ExpiresAt) {
			setFailureCause(w, hostruntime.TransitionRefusalCause("transition_authority", "invalid", "preparation outlives grant"))
			http.Error(w, "invalid transition authority", 403)
			return
		}
		if stale := h.transitionStale(r.Context(), c); stale != "" {
			cause := hostruntime.TransitionRefusalCause("transition_generation", "invalid", stale)
			logTransitionResumeFailure("prepare", c, cause)
			setFailureCause(w, cause)
			http.Error(w, "invalid transition authority", 403)
			return
		}
		if e := http.NewResponseController(w).SetWriteDeadline(q.ExpiresAt); e != nil && !errors.Is(e, http.ErrNotSupported) {
			cause := hostruntime.TransitionRefusalCause("transition_session", "unknown", "preparation write deadline unavailable")
			logTransitionResumeFailure("prepare", c, cause)
			setFailureCause(w, cause)
			http.Error(w, "preparation deadline unavailable", 409)
			return
		}
		ctx, cancel := context.WithDeadline(h.transitionContext(r.Context()), q.ExpiresAt)
		defer cancel()
		out, e := m.PrepareTransitionResume(ctx, q, h.trust.verifierFor(in.Grant), h.transitionPolicy)
		if e != nil || !out.ValidFor(q) || !q.ValidAt(time.Now().UTC()) || authority() != nil {
			cause := hostruntime.TransitionResumeFailureCause(e)
			if e == nil && out.ValidFor(q) {
				// The helper's own result was valid but the request or
				// its grant expired while the manager ran.
				cause = hostruntime.TransitionRefusalCause("transition_authority", "deadline_exceeded", "preparation authority expired")
			}
			logTransitionResumeFailure("prepare", c, cause)
			setFailureCause(w, cause)
			http.Error(w, "transition preparation unavailable", 409)
			return
		}
		write(out)
	case checkpointPrefix + "transition-resume":
		var a hostruntime.TransitionExecutionAuthorization
		if !decode(&a) || !a.ValidAt(h.trust.verifierFor(a.Grant), time.Now().UTC()) {
			http.Error(w, "invalid transition execution", 403)
			return
		}
		c := a.Execution.Request.Command
		if stale := h.transitionStale(r.Context(), c); stale != "" {
			cause := hostruntime.TransitionRefusalCause("transition_generation", "invalid", stale)
			logTransitionResumeFailure("launch", c, cause)
			setFailureCause(w, cause)
			http.Error(w, "transition generation changed", 403)
			return
		}
		until := a.Grant.Payload.ExpiresAt
		if a.Execution.Preparation.ExpiresAt.Before(until) {
			until = a.Execution.Preparation.ExpiresAt
		}
		ctx, cancel := context.WithDeadline(r.Context(), until)
		defer cancel()
		out, e := m.ExecuteTransitionResume(ctx, a)
		if e != nil || !out.ValidForExecution(a.Execution) || !a.ValidAt(h.trust.verifierFor(a.Grant), time.Now().UTC()) {
			cause := hostruntime.TransitionResumeFailureCause(e)
			if e == nil && out.ValidForExecution(a.Execution) {
				cause = hostruntime.TransitionRefusalCause("transition_authority", "deadline_exceeded", "execution authority expired")
			}
			logTransitionResumeFailure("launch", c, cause)
			setFailureCause(w, cause)
			http.Error(w, "transition execution unavailable; use exact lookup", 409)
			return
		}
		write(out)
	default:
		http.Error(w, "not found", 404)
	}
}
func PrepareTransitionResume(ctx context.Context, socket string, q hostruntime.TransitionResumePreparationRequest, g executiongrant.Grant) (hostruntime.TransitionResumePreparation, error) {
	var out hostruntime.TransitionResumePreparation
	if !q.ValidAt(time.Now().UTC()) {
		return out, hostruntime.ErrInvalid
	}
	raw, e := json.Marshal(transitionResumePrepareRequest{q, g})
	if e != nil {
		return out, e
	}
	ctx, cancel := context.WithDeadline(ctx, q.ExpiresAt)
	defer cancel()
	e = helperRequest(ctx, socket, 0, executiongrant.CheckpointResumeRetirementPrepareMaxLifetime, "POST", checkpointPrefix+"transition-resume-prepare", bytes.NewReader(raw), &out)
	if e == nil && (!out.ValidFor(q) || !q.ValidAt(time.Now().UTC())) {
		e = hostruntime.ErrInvalid
	}
	return out, e
}
func ExecuteTransitionResume(ctx context.Context, socket string, a hostruntime.TransitionExecutionAuthorization) (hostruntime.TransitionResumeResult, error) {
	var out hostruntime.TransitionResumeResult
	if !a.Execution.Valid() {
		return out, hostruntime.ErrInvalid
	}
	e := checkpointRequest(ctx, socket, "transition-resume", a, &out)
	if e == nil && !out.ValidForExecution(a.Execution) {
		e = hostruntime.ErrInvalid
	}
	return out, e
}
func LookupTransitionResume(ctx context.Context, socket string, c hostruntime.TransitionResumeCommand) (hostruntime.TransitionResumeResult, bool, error) {
	var zero hostruntime.TransitionResumeResult
	var out checkpointLookup[hostruntime.TransitionResumeResult]
	if !c.Valid() {
		return zero, false, hostruntime.ErrInvalid
	}
	e := checkpointRequest(ctx, socket, "transition-resume-lookup", c, &out)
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
