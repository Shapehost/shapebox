package nodeclient

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// The node delivery of a suspend abort (CKP-105 follow-up, slice S4 of
// docs/design/checkpoint-post-pause-recovery.md §4.3): the CP hands out a
// suspend_aborting checkpoint; the node looks the abort up once, asks the CP
// for a grant of scope linux_checkpoint_suspend_abort, journals its intent,
// calls the helper (S3) and delivers the receipt, or the helper's typed
// final refusal. After a lost response it adopts only a receipt of exactly
// this command (CKP-18/CKP-100).

// SuspendAbortRefused is the helper's typed, final refusal of one abort
// command (observation stale, publication traced, owner lost): no later
// attempt of the same command can succeed. The runtime adapter returns it;
// any other error is retried.
type SuspendAbortRefused struct {
	Refusal string
	Err     error
}

func (e *SuspendAbortRefused) Error() string {
	return fmt.Sprintf("suspend abort refused: %s: %v", e.Refusal, e.Err)
}

func (e *SuspendAbortRefused) Unwrap() error { return e.Err }

type suspendAbortState struct {
	Command hostruntime.SuspendAbortCommand `json:"command"`
	Result  *hostruntime.SuspendAbortResult `json:"result,omitempty"`
	// Refusal is the helper's typed final refusal, journaled before the CP
	// is told, so a lost acknowledgement is replayed.
	Refusal string `json:"refusal,omitempty"`
}

func (s checkpointState) validSuspendAbort() bool {
	r := s.SuspendAbort
	if r == nil || s.Version != 1 || !r.Command.Valid() || s.SHA256 != r.Command.SHA256() || s.CheckpointID != r.Command.Suspend().CheckpointID {
		return false
	}
	// Disallow every other checkpoint phase payload, including future additions.
	rest := s
	rest.SuspendAbort = nil
	rest.Version = 0
	rest.Phase = ""
	rest.CheckpointID = ""
	rest.SHA256 = ""
	rest.Intent = false
	rest.Completed = false
	if rest != (checkpointState{}) {
		return false
	}
	if r.Result != nil && (r.Refusal != "" || !s.Intent || !r.Result.ValidFor(r.Command)) {
		return false
	}
	if r.Refusal != "" && (!s.Intent || (r.Refusal != machines.SuspendAbortRefusedStale && r.Refusal != machines.SuspendAbortRefusedTraced && r.Refusal != machines.SuspendAbortRefusedOwnerLost)) {
		return false
	}
	return !s.Completed || r.Result != nil || r.Refusal != ""
}

// suspendAbortAdvertised reports whether the heartbeat advertises
// machines.SuspendAbortCapability: the helper abort and its lookup are
// installed and the helper socket configured. The caller holds mu.
func (c *Client) suspendAbortAdvertised() bool {
	return c.checkpointRuntime.SuspendAbort != nil && c.checkpointRuntime.SuspendAbortLookup != nil && c.cfg.HelperSocket != ""
}

func (c *Client) flushSuspendAbort(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid suspend abort journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	runtime, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	state := s.SuspendAbort
	q := state.Command
	src := q.Suspend().Source
	outcome := func(v string, attrs ...any) {
		slog.Info("checkpoint_suspend_abort", append([]any{"checkpoint_id", s.CheckpointID, "operation_id", q.OperationID, "outcome", v}, attrs...)...)
	}
	if socket == "" || node != src.NodeID || runtime.SuspendAbort == nil || runtime.SuspendAbortLookup == nil {
		return errors.New("suspend abort helper unavailable")
	}
	save := func() error { return c.saveCheckpoint(s) }
	if state.Result == nil && state.Refusal == "" {
		result, found, err := runtime.SuspendAbortLookup(ctx, socket, q)
		if err != nil {
			return err
		}
		if found {
			if !result.ValidFor(q) {
				return errors.New("invalid suspend abort lookup")
			}
			s.Intent = true
			state.Result = &result
			if err = save(); err != nil {
				return err
			}
		}
	}
	if state.Result == nil && state.Refusal == "" {
		var auth struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/suspend-abort-authorize", map[string]string{"checkpoint_id": s.CheckpointID, "command_sha256": s.SHA256}, &auth); err != nil {
			outcome("not_authorized")
			return err
		}
		p := auth.Grant.Payload
		now := time.Now()
		if p.Scope != executiongrant.CheckpointSuspendAbortScope || p.CommandSHA256 != s.SHA256 || p.NodeID != node || p.NodeGenerationSHA256 != src.NodeGenerationSHA256 || p.OperationID != q.OperationID || !now.Before(p.ExpiresAt) || p.IssuedAt.After(now.Add(5*time.Second)) || p.ExpiresAt.Sub(p.IssuedAt) > executiongrant.CheckpointMaxLifetime {
			outcome("binding_mismatch")
			return errors.New("suspend abort authority binding")
		}
		s.Intent = true
		if err := save(); err != nil {
			return err
		}
		result, err := runtime.SuspendAbort(ctx, socket, q, auth.Grant)
		var refused *SuspendAbortRefused
		switch {
		case err != nil && errors.As(err, &refused):
			state.Refusal = refused.Refusal
			outcome("refused", "refusal", refused.Refusal)
		case err != nil:
			// CKP-18/CKP-100: a refused, late or lost response does not
			// decide the outcome. One lookup in this delivery adopts the
			// durable receipt of exactly this command; without one the abort
			// stays uncertain and nothing more runs in this delivery.
			if result, err = lookupAfterLostResponse(err, func() (hostruntime.SuspendAbortResult, bool, error) {
				return runtime.SuspendAbortLookup(ctx, socket, q)
			}, func(v hostruntime.SuspendAbortResult) bool { return v.ValidFor(q) }); err != nil {
				outcome("uncertain")
				return err
			}
			state.Result = &result
		case !result.ValidFor(q):
			return errors.New("invalid suspend abort receipt")
		default:
			state.Result = &result
		}
		if err := save(); err != nil {
			return err
		}
	}
	var ack struct {
		Checkpoint machines.CheckpointOperation `json:"checkpoint"`
		Replayed   bool                         `json:"replayed"`
	}
	if state.Refusal != "" {
		report := machines.SuspendAbortRefusalReport{Version: 1, CheckpointID: s.CheckpointID, OperationID: q.OperationID, CommandSHA256: s.SHA256, Refusal: state.Refusal}
		if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/suspend-abort-refuse", report, &ack); err != nil {
			return err
		}
		if o := ack.Checkpoint; o.ID != s.CheckpointID || o.NodeID != node || o.State != "suspend_recovery_required" || o.SuspendAbort == nil || o.SuspendAbort.Refusal != state.Refusal {
			return errors.New("invalid suspend abort refusal acknowledgement")
		}
	} else {
		if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/suspend-abort-complete", state.Result, &ack); err != nil {
			return err
		}
		if o := ack.Checkpoint; o.ID != s.CheckpointID || o.NodeID != node || o.State != "suspend_aborted" || o.SuspendAbortReceipt == nil || !sameCheckpointJSON(o.SuspendAbortReceipt, state.Result) {
			return errors.New("invalid suspend abort completion acknowledgement")
		}
		outcome("aborted", "class", string(state.Result.Class), "resumed", state.Result.ResumeSentAt != nil, "clock_sync", state.Result.ClockSync)
	}
	s.Completed = true
	if err := save(); err != nil {
		return err
	}
	// The aborted suspend's own delivery record (S1: retained, never
	// completed) is settled now; its failure record goes with it at the
	// next pass (pruneSuspendFailures).
	records, err := c.readCheckpoints()
	if err != nil {
		return err
	}
	suspended := q.Suspend()
	return c.compactCheckpointRecords(records, func(old checkpointState) bool {
		return old.Phase == "suspend" && old.CheckpointID == s.CheckpointID && old.Suspend != nil && old.Suspend.SHA256() == suspended.SHA256() && old.result() == nil
	})
}
