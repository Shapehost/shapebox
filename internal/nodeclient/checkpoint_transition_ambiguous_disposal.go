package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"time"
)

// A stable recovery command is the journal identity. Preparation sessions may
// expire; their authority never changes which exact operation is being delivered.
// Persist execution intent before calling the helper and receipt before delivery.
type transitionAmbiguousDisposalState struct {
	Command         hostruntime.TransitionAmbiguousDisposalCommand             `json:"command"`
	Request         *hostruntime.TransitionAmbiguousDisposalPreparationRequest `json:"request,omitempty"`
	Preparation     *hostruntime.TransitionAmbiguousDisposalPreparation        `json:"preparation,omitempty"`
	ExecutionIntent bool                                                       `json:"execution_intent,omitempty"`
	Result          *hostruntime.TransitionAmbiguousDisposalResult             `json:"result,omitempty"`
}

func (s checkpointState) validTransitionAmbiguousDisposal() bool {
	r := s.TransitionAmbiguousDisposal
	if r == nil || s.Version != 1 || !r.Command.Valid() || s.SHA256 != r.Command.SHA256() || s.CheckpointID != r.Command.Retirement.Command.Execution.Request.Command.Manifest.CheckpointID {
		return false
	}
	// Disallow every other checkpoint phase payload, including future additions.
	rest := s
	rest.TransitionAmbiguousDisposal = nil
	rest.Version = 0
	rest.Phase = ""
	rest.CheckpointID = ""
	rest.SHA256 = ""
	rest.Intent = false
	rest.Completed = false
	if rest != (checkpointState{}) {
		return false
	}
	if r.Request != nil && (!r.Request.Valid() || r.Request.Command.SHA256() != s.SHA256) {
		return false
	}
	if r.Preparation != nil && (r.Request == nil || !r.Preparation.ValidFor(r.Command) || r.Preparation.RequestSHA256 != r.Request.SHA256() || !r.Preparation.ExpiresAt.Equal(r.Request.ExpiresAt) || r.Preparation.PreparedAt.Before(r.Request.IssuedAt)) {
		return false
	}
	if r.ExecutionIntent && (!s.Intent || r.Preparation == nil) {
		return false
	}
	// Lookup can recover an already durable result without a locally retained
	// preparation session. The exact command and full result remain validated.
	if r.Result != nil && (!s.Intent || !r.Result.ValidFor(r.Command)) {
		return false
	}
	return !s.Completed || r.Result != nil
}

func (c *Client) flushTransitionAmbiguousDisposal(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid transition recovery journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	runtime, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	state := s.TransitionAmbiguousDisposal
	q := state.Command
	if socket == "" || node != q.Retirement.Command.Execution.Request.Command.Manifest.Source.NodeID {
		return errors.New("transition recovery helper unavailable")
	}
	save := func() error { return c.saveCheckpoint(s) }
	if state.Result == nil {
		if runtime.TransitionAmbiguousDisposalLookup == nil {
			return errors.New("transition recovery lookup unavailable")
		}
		result, found, err := runtime.TransitionAmbiguousDisposalLookup(ctx, socket, q)
		if err != nil {
			return err
		}
		if found {
			if !result.ValidFor(q) {
				return errors.New("invalid transition recovery lookup")
			}
			s.Intent = true
			state.Result = &result
			if err = save(); err != nil {
				return err
			}
		}
	}
	authority := func(g executiongrant.Grant, scope, hash string, limit time.Duration) bool {
		p := g.Payload
		now := time.Now()
		return p.Scope == scope && p.CommandSHA256 == hash && p.NodeID == node && p.NodeGenerationSHA256 == q.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256 && p.OperationID == q.OperationID && now.Before(p.ExpiresAt) && !p.IssuedAt.After(now.Add(5*time.Second)) && p.ExpiresAt.After(p.IssuedAt) && p.ExpiresAt.Sub(p.IssuedAt) <= limit
	}
	if state.Result == nil {
		if runtime.TransitionAmbiguousDisposalPrepare == nil || runtime.TransitionAmbiguousDisposalExecute == nil {
			return errors.New("transition recovery runtime unavailable")
		}
		if state.Preparation == nil || !time.Now().Before(state.Preparation.ExpiresAt) {
			var response struct {
				Request hostruntime.TransitionAmbiguousDisposalPreparationRequest `json:"request"`
				Grant   executiongrant.Grant                                      `json:"grant"`
			}
			if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-ambiguous-disposal-prepare-authorize", map[string]string{"operation_id": q.OperationID, "command_sha256": s.SHA256}, &response); err != nil {
				return err
			}
			request := response.Request
			if !request.ValidAt(time.Now().UTC()) || request.Command.SHA256() != s.SHA256 || request.ExpiresAt.After(response.Grant.Payload.ExpiresAt) || !authority(response.Grant, executiongrant.CheckpointTransitionAmbiguousDisposalPrepareScope, request.SHA256(), executiongrant.CheckpointResumeRetirementPrepareMaxLifetime) {
				return errors.New("invalid transition recovery preparation authority")
			}
			// Outer Intent is never cleared: any earlier mutation remains uncertain.
			// Exact same-command repair is recorded independently by CP and helper.
			state.Request = &request
			state.Preparation = nil
			state.ExecutionIntent = false
			if err := save(); err != nil {
				return err
			}
			prep, err := runtime.TransitionAmbiguousDisposalPrepare(ctx, socket, request, response.Grant)
			if err != nil {
				return err
			}
			if !prep.ValidFor(q) || prep.RequestSHA256 != request.SHA256() || !prep.ExpiresAt.Equal(request.ExpiresAt) || prep.PreparedAt.Before(request.IssuedAt) || !time.Now().Before(prep.ExpiresAt) {
				return errors.New("invalid transition recovery preparation")
			}
			state.Preparation = &prep
			if err = save(); err != nil {
				return err
			}
		}
		execution := hostruntime.TransitionAmbiguousDisposalExecution{Command: q, Preparation: *state.Preparation}
		var response struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-ambiguous-disposal-authorize", execution, &response); err != nil {
			return err
		}
		if !authority(response.Grant, executiongrant.CheckpointTransitionAmbiguousDisposalScope, execution.SHA256(), executiongrant.CheckpointMaxLifetime) {
			return errors.New("invalid transition recovery execution authority")
		}
		s.Intent = true
		state.ExecutionIntent = true
		if err := save(); err != nil {
			return err
		}
		result, err := runtime.TransitionAmbiguousDisposalExecute(ctx, socket, execution, response.Grant)
		if err != nil {
			// CKP-18: a refused, late or lost response does not decide the
			// outcome. One lookup in this delivery adopts the durable receipt of
			// exactly this execution; without one the execution stays uncertain
			// and nothing more runs in this delivery.
			if result, err = lookupAfterLostResponse(err, func() (hostruntime.TransitionAmbiguousDisposalResult, bool, error) {
				return runtime.TransitionAmbiguousDisposalLookup(ctx, socket, q)
			}, execution.AcceptsResult); err != nil {
				return err
			}
		} else if !execution.AcceptsResult(result) {
			return errors.New("invalid transition recovery execution receipt")
		}
		state.Result = &result
		if err = save(); err != nil {
			return err
		}
	}
	var ack struct {
		Checkpoint *machines.TransitionAmbiguousDisposalOperation `json:"checkpoint"`
		Replayed   bool                                           `json:"replayed"`
	}
	if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-ambiguous-disposal-complete", state.Result, &ack); err != nil {
		return err
	}
	if ack.Checkpoint == nil || ack.Checkpoint.CheckpointID != s.CheckpointID || ack.Checkpoint.Command.SHA256() != s.SHA256 || !sameCheckpointJSON(ack.Checkpoint.Result, state.Result) {
		return errors.New("invalid transition recovery completion acknowledgement")
	}
	// Preserve unrelated journals. Explicit transition delivery acknowledges only this exact command.
	s.Completed = true
	return save()
}
