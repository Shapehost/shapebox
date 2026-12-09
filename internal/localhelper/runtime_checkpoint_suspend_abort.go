package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// RuntimeSuspendAbortRequest is the node's request to abort one suspend that
// failed after its durable intent back to running (CKP-105 follow-up, slice
// S3 of docs/design/checkpoint-post-pause-recovery.md). The lookup sends the
// command alone.
type RuntimeSuspendAbortRequest struct {
	Command hostruntime.SuspendAbortCommand `json:"command"`
	Grant   executiongrant.Grant            `json:"grant"`
}

// RuntimeSuspendAbortLookupReply is the lookup answer: the receipt when there is
// one, and whether the abort intent exists without one (intent_without_result).
type RuntimeSuspendAbortLookupReply struct {
	Version       int                             `json:"version"`
	CommandSHA256 string                          `json:"command_sha256"`
	Found         bool                            `json:"found"`
	Intent        bool                            `json:"intent"`
	Result        *hostruntime.SuspendAbortResult `json:"result,omitempty"`
}

type runtimeSuspendAborter interface {
	AbortSuspendReceipt(context.Context, hostruntime.SuspendAbortCommand) (hostruntime.ExecutedReceipt[hostruntime.SuspendAbortResult], error)
	LookupSuspendAbort(context.Context, hostruntime.SuspendAbortCommand) (hostruntime.SuspendAbortResult, bool, bool, error)
}

// The typed 409 answers of the abort route. Each names a refusal that changed
// nothing a later probe or abort cannot account for.
const (
	suspendAbortStale     = "suspend abort observation stale"
	suspendAbortTraced    = "suspend abort publication traced"
	suspendAbortOwnerLost = "suspend abort owner lost"
	suspendAbortUndecided = "suspend abort undecided"
	suspendAbortFailed    = "suspend abort unavailable"
)

// Typed errors of RuntimeSuspendAbort, from the route's 409 answers.
var (
	ErrSuspendAbortStale     = errors.New(suspendAbortStale)
	ErrSuspendAbortTraced    = errors.New(suspendAbortTraced)
	ErrSuspendAbortOwnerLost = errors.New(suspendAbortOwnerLost)
	ErrSuspendAbortUndecided = errors.New(suspendAbortUndecided)
)

func suspendAbortRefusal(err error) string {
	switch {
	case errors.Is(err, hostruntime.ErrSuspendAbortObservationStale):
		return suspendAbortStale
	case errors.Is(err, hostruntime.ErrSuspendAbortPublicationTraced):
		return suspendAbortTraced
	case errors.Is(err, hostruntime.ErrSuspendAbortOwnerLost):
		return suspendAbortOwnerLost
	case errors.Is(err, hostruntime.ErrSuspendRecoveryUndecided):
		return suspendAbortUndecided
	}
	return suspendAbortFailed
}

// serveSuspendAbort answers checkpoints/suspend-abort and
// checkpoints/suspend-abort-lookup. The abort grant binds the command digest,
// the node, the suspend's node generation and the abort operation, and the
// helper's observed host generation must still equal the suspend's
// (checkpointAuthority): a reboot or a helper restart ends the authority
// before the manager runs. The lookup answers from the journal alone.
func (h *runtimeHandler) serveSuspendAbort(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid suspend abort", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	defer r.Body.Close()
	var in RuntimeSuspendAbortRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || !in.Command.Valid() {
		http.Error(w, "invalid suspend abort", 400)
		return
	}
	manager, ok := h.manager.(runtimeSuspendAborter)
	if !ok {
		http.Error(w, "suspend abort unavailable", 409)
		return
	}
	c := in.Command
	s := c.Suspend()
	if r.URL.Path == checkpointPrefix+"suspend-abort-lookup" {
		out, found, intent, e := manager.LookupSuspendAbort(r.Context(), c)
		if e != nil || found && (!out.ValidFor(c) || !intent) {
			http.Error(w, "suspend abort lookup unavailable", 409)
			return
		}
		reply := RuntimeSuspendAbortLookupReply{Version: 1, CommandSHA256: c.SHA256(), Found: found, Intent: intent}
		if found {
			reply.Result = &out
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reply)
		return
	}
	authorizedAt := func(at time.Time) bool {
		return h.checkpointAuthorityAt(r.Context(), in.Grant, executiongrant.CheckpointSuspendAbortScope, c.SHA256(), c.OperationID, s.Source, s.Resources, at) == nil
	}
	entered := time.Now().UTC()
	if !authorizedAt(entered) {
		http.Error(w, "invalid suspend abort authority", 403)
		return
	}
	until := in.Grant.Payload.ExpiresAt
	ctx, cancel := context.WithDeadline(r.Context(), until)
	defer cancel()
	out, e := manager.AbortSuspendReceipt(ctx, c)
	if e != nil {
		refusal := suspendAbortRefusal(e)
		slog.Info("checkpoint_suspend_abort", "checkpoint_id", s.CheckpointID, "operation_id", c.OperationID, "outcome", "refused", "cause", refusal)
		http.Error(w, refusal, 409)
		return
	}
	// CKP-18/CKP-100: a fresh receipt binds the grant where its authority
	// was needed: at the Resume send when one was sent (the steps after it
	// only record, §4.3), else at its completion. A replay of this helper's
	// own receipt for the command binds at entry.
	at, ok := executedReceiptAt(out, in.Grant, out.Result.AuthorityAt(), entered, until)
	if !out.Result.ValidFor(c) || !ok || !authorizedAt(at) {
		slog.Info("checkpoint_suspend_abort", "checkpoint_id", s.CheckpointID, "operation_id", c.OperationID, "outcome", "unavailable")
		http.Error(w, suspendAbortFailed, 409)
		return
	}
	slog.Info("checkpoint_suspend_abort", "checkpoint_id", s.CheckpointID, "operation_id", c.OperationID, "outcome", "aborted", "class", string(out.Result.Class), "removed", len(out.Result.Removed), "resumed", out.Result.ResumeSentAt != nil, "clock_sync", out.Result.ClockSync, "replayed", out.Replayed())
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out.Result)
}

// RuntimeSuspendAbort is the node's client for the abort route. A typed 409
// answer becomes the matching Err* of this package.
func RuntimeSuspendAbort(ctx context.Context, socket string, c hostruntime.SuspendAbortCommand, g executiongrant.Grant) (hostruntime.SuspendAbortResult, error) {
	var out hostruntime.SuspendAbortResult
	if !c.Valid() {
		return out, hostruntime.ErrInvalid
	}
	if err := checkpointRequest(ctx, socket, "suspend-abort", RuntimeSuspendAbortRequest{Command: c, Grant: g}, &out); err != nil {
		var rejection *HelperRejection
		if errors.As(err, &rejection) {
			for _, typed := range []error{ErrSuspendAbortStale, ErrSuspendAbortTraced, ErrSuspendAbortOwnerLost, ErrSuspendAbortUndecided} {
				if rejection.SuspendAbortRefusal() == typed.Error() {
					return hostruntime.SuspendAbortResult{}, errors.Join(typed, err)
				}
			}
		}
		return hostruntime.SuspendAbortResult{}, err
	}
	if !out.ValidFor(c) {
		return hostruntime.SuspendAbortResult{}, hostruntime.ErrInvalid
	}
	return out, nil
}

// RuntimeSuspendAbortLookup is the node's one lookup after a lost response.
func RuntimeSuspendAbortLookup(ctx context.Context, socket string, c hostruntime.SuspendAbortCommand) (RuntimeSuspendAbortLookupReply, error) {
	var out RuntimeSuspendAbortLookupReply
	if !c.Valid() {
		return out, hostruntime.ErrInvalid
	}
	if err := checkpointRequest(ctx, socket, "suspend-abort-lookup", RuntimeSuspendAbortRequest{Command: c}, &out); err != nil {
		return RuntimeSuspendAbortLookupReply{}, err
	}
	if out.Version != 1 || out.CommandSHA256 != c.SHA256() || out.Found != (out.Result != nil) || out.Found && (!out.Intent || !out.Result.ValidFor(c)) {
		return RuntimeSuspendAbortLookupReply{}, hostruntime.ErrInvalid
	}
	return out, nil
}
