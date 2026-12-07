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

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// RuntimeSuspendResidueDisposalRequest is the node's request to dispose of the
// residue of one R4 suspend (CKP-105 follow-up, slice S5b of
// docs/design/checkpoint-post-pause-recovery.md). The lookup sends the command
// alone.
type RuntimeSuspendResidueDisposalRequest struct {
	Command hostruntime.SuspendResidueDisposalCommand `json:"command"`
	Grant   executiongrant.Grant                      `json:"grant"`
}

// RuntimeSuspendResidueDisposalLookupReply is the lookup answer: the receipt
// when there is one, and whether the disposal intent exists without one
// (intent_without_result).
type RuntimeSuspendResidueDisposalLookupReply struct {
	Version       int                                       `json:"version"`
	CommandSHA256 string                                    `json:"command_sha256"`
	Found         bool                                      `json:"found"`
	Intent        bool                                      `json:"intent"`
	Result        *hostruntime.SuspendResidueDisposalResult `json:"result,omitempty"`
}

type runtimeSuspendResidueDisposer interface {
	DisposeSuspendResidueReceipt(context.Context, hostruntime.SuspendResidueDisposalCommand) (hostruntime.ExecutedReceipt[hostruntime.SuspendResidueDisposalResult], error)
	LookupSuspendResidueDisposal(context.Context, hostruntime.SuspendResidueDisposalCommand) (hostruntime.SuspendResidueDisposalResult, bool, bool, error)
}

// The typed 409 answers of the disposal route. Each names a refusal that
// changed nothing.
const (
	suspendDisposalStale     = "suspend residue disposal observation stale"
	suspendDisposalTraced    = "suspend residue disposal publication traced"
	suspendDisposalOwnerLive = "suspend residue disposal owner live"
	suspendDisposalFailed    = "suspend residue disposal unavailable"
)

// Typed errors of RuntimeSuspendResidueDisposal, from the route's 409 answers.
var (
	ErrSuspendDisposalStale     = errors.New(suspendDisposalStale)
	ErrSuspendDisposalTraced    = errors.New(suspendDisposalTraced)
	ErrSuspendDisposalOwnerLive = errors.New(suspendDisposalOwnerLive)
)

func suspendDisposalRefusal(err error) string {
	switch {
	case errors.Is(err, hostruntime.ErrSuspendDisposalStale):
		return suspendDisposalStale
	case errors.Is(err, hostruntime.ErrSuspendDisposalPublicationTraced):
		return suspendDisposalTraced
	case errors.Is(err, hostruntime.ErrSuspendDisposalOwnerLive):
		return suspendDisposalOwnerLive
	}
	return suspendDisposalFailed
}

// serveSuspendResidueDisposal answers checkpoints/suspend-residue-dispose and
// checkpoints/suspend-residue-dispose-lookup. The grant is historical
// authority, like the suspend recovery probe's: it binds the command digest,
// the node, the suspend's node generation and the disposal operation, and is
// verified before the manager and again at the receipt. It does not require
// the current host generation to equal the suspend's: R4 is exactly the owner
// a helper restart or a reboot lost, and no guest is involved. The lookup
// answers from the journal alone.
func (h *runtimeHandler) serveSuspendResidueDisposal(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid suspend residue disposal", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	defer r.Body.Close()
	var in RuntimeSuspendResidueDisposalRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || !in.Command.Valid() {
		http.Error(w, "invalid suspend residue disposal", 400)
		return
	}
	manager, ok := h.manager.(runtimeSuspendResidueDisposer)
	if !ok {
		http.Error(w, "suspend residue disposal unavailable", 409)
		return
	}
	c := in.Command
	s := c.Suspend().Source
	if r.URL.Path == checkpointPrefix+"suspend-residue-dispose-lookup" {
		out, found, intent, e := manager.LookupSuspendResidueDisposal(r.Context(), c)
		if e != nil || found && (!out.ValidFor(c) || !intent) {
			http.Error(w, "suspend residue disposal lookup unavailable", 409)
			return
		}
		reply := RuntimeSuspendResidueDisposalLookupReply{Version: 1, CommandSHA256: c.SHA256(), Found: found, Intent: intent}
		if found {
			reply.Result = &out
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reply)
		return
	}
	authorizedAt := func(at time.Time) bool {
		return s.NodeID == h.trust.NodeID && executiongrant.VerifyCheckpointFor(h.trust.verifierFor(in.Grant), in.Grant, executiongrant.CheckpointSuspendResidueDisposalScope, c.SHA256(), s.NodeID, s.NodeGenerationSHA256, c.OperationID, at) == nil
	}
	entered := time.Now().UTC()
	if !authorizedAt(entered) {
		http.Error(w, "invalid suspend residue disposal authority", 403)
		return
	}
	until := in.Grant.Payload.ExpiresAt
	ctx, cancel := context.WithDeadline(r.Context(), until)
	defer cancel()
	out, e := manager.DisposeSuspendResidueReceipt(ctx, c)
	if e != nil {
		refusal := suspendDisposalRefusal(e)
		slog.Info("checkpoint_suspend_residue_disposal", "checkpoint_id", c.Suspend().CheckpointID, "operation_id", c.OperationID, "outcome", "refused", "cause", refusal)
		http.Error(w, refusal, 409)
		return
	}
	// CKP-18/CKP-100: a fresh receipt binds the grant at its completion; a
	// replay of this helper's own receipt for the command binds at entry.
	at, ok := executedReceiptAt(out, in.Grant, out.Result.CompletedAt, entered, until)
	if !out.Result.ValidFor(c) || !ok || !authorizedAt(at) {
		slog.Info("checkpoint_suspend_residue_disposal", "checkpoint_id", c.Suspend().CheckpointID, "operation_id", c.OperationID, "outcome", "unavailable")
		http.Error(w, suspendDisposalFailed, 409)
		return
	}
	slog.Info("checkpoint_suspend_residue_disposal", "checkpoint_id", c.Suspend().CheckpointID, "operation_id", c.OperationID, "outcome", "disposed", "removed", len(out.Result.Removed), "replayed", out.Replayed())
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out.Result)
}

// RuntimeSuspendResidueDisposal is the node's client for the disposal route.
// A typed 409 answer becomes the matching Err* of this package.
func RuntimeSuspendResidueDisposal(ctx context.Context, socket string, c hostruntime.SuspendResidueDisposalCommand, g executiongrant.Grant) (hostruntime.SuspendResidueDisposalResult, error) {
	var out hostruntime.SuspendResidueDisposalResult
	if !c.Valid() {
		return out, hostruntime.ErrInvalid
	}
	if err := checkpointRequest(ctx, socket, "suspend-residue-dispose", RuntimeSuspendResidueDisposalRequest{Command: c, Grant: g}, &out); err != nil {
		var rejection *HelperRejection
		if errors.As(err, &rejection) {
			for _, typed := range []error{ErrSuspendDisposalStale, ErrSuspendDisposalTraced, ErrSuspendDisposalOwnerLive} {
				if rejection.SuspendAbortRefusal() == typed.Error() {
					return hostruntime.SuspendResidueDisposalResult{}, errors.Join(typed, err)
				}
			}
		}
		return hostruntime.SuspendResidueDisposalResult{}, err
	}
	if !out.ValidFor(c) {
		return hostruntime.SuspendResidueDisposalResult{}, hostruntime.ErrInvalid
	}
	return out, nil
}

// RuntimeSuspendResidueDisposalLookup is the node's one lookup after a lost
// response.
func RuntimeSuspendResidueDisposalLookup(ctx context.Context, socket string, c hostruntime.SuspendResidueDisposalCommand) (RuntimeSuspendResidueDisposalLookupReply, error) {
	var out RuntimeSuspendResidueDisposalLookupReply
	if !c.Valid() {
		return out, hostruntime.ErrInvalid
	}
	if err := checkpointRequest(ctx, socket, "suspend-residue-dispose-lookup", RuntimeSuspendResidueDisposalRequest{Command: c}, &out); err != nil {
		return RuntimeSuspendResidueDisposalLookupReply{}, err
	}
	if out.Version != 1 || out.CommandSHA256 != c.SHA256() || out.Found != (out.Result != nil) || out.Found && (!out.Intent || !out.Result.ValidFor(c)) {
		return RuntimeSuspendResidueDisposalLookupReply{}, hostruntime.ErrInvalid
	}
	return out, nil
}
