package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"time"
)

// A stable disposal command is the journal identity. Preparation sessions may
// expire; their authority never changes which failed attempt is being retired.
// Persist execution intent before calling the helper and receipt before delivery.
type resumeDisposalState struct {
	Command         hostruntime.CheckpointResumeDisposalCommand             `json:"command"`
	Request         *hostruntime.CheckpointResumeDisposalPreparationRequest `json:"request,omitempty"`
	Preparation     *hostruntime.CheckpointResumeDisposalPreparation        `json:"preparation,omitempty"`
	ExecutionIntent bool                                                    `json:"execution_intent,omitempty"`
	Result          *hostruntime.CheckpointResumeDisposalResult             `json:"result,omitempty"`
}

func (s checkpointState) validResumeDisposal() bool {
	r := s.ResumeDisposal
	if r == nil || s.Version != 1 || !r.Command.Valid() || s.SHA256 != r.Command.SHA256() || s.CheckpointID != r.Command.Retirement.Command.Resume.Manifest.CheckpointID {
		return false
	}
	// Disallow every other checkpoint phase payload, including future additions.
	rest := s
	rest.ResumeDisposal = nil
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

func (c *Client) flushResumeDisposal(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid resume disposal journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	runtime, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	state := s.ResumeDisposal
	q := state.Command
	if socket == "" || node != q.Retirement.Command.Resume.Manifest.Source.NodeID {
		return errors.New("disposal helper unavailable")
	}
	save := func() error { return c.saveCheckpoint(s) }
	if state.Result == nil {
		if runtime.ResumeDisposalLookup == nil {
			return errors.New("disposal lookup unavailable")
		}
		result, found, err := runtime.ResumeDisposalLookup(ctx, socket, q)
		if err != nil {
			return err
		}
		if found {
			if !result.ValidFor(q) {
				return errors.New("invalid disposal lookup")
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
		return p.Scope == scope && p.CommandSHA256 == hash && p.NodeID == node && p.NodeGenerationSHA256 == q.Retirement.Command.Resume.Identity.NodeGenerationSHA256 && p.OperationID == q.OperationID && now.Before(p.ExpiresAt) && !p.IssuedAt.After(now.Add(5*time.Second)) && p.ExpiresAt.After(p.IssuedAt) && p.ExpiresAt.Sub(p.IssuedAt) <= limit
	}
	if state.Result == nil {
		if runtime.ResumeDisposalPrepare == nil || runtime.ResumeDisposalExecute == nil {
			return errors.New("disposal runtime unavailable")
		}
		if state.Preparation == nil || !time.Now().Before(state.Preparation.ExpiresAt) {
			var response struct {
				Request hostruntime.CheckpointResumeDisposalPreparationRequest `json:"request"`
				Grant   executiongrant.Grant                                   `json:"grant"`
			}
			if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/resume-disposal-prepare-authorize", map[string]string{"operation_id": q.OperationID, "command_sha256": s.SHA256}, &response); err != nil {
				return err
			}
			request := response.Request
			if !request.ValidAt(time.Now().UTC()) || request.Command.SHA256() != s.SHA256 || request.ExpiresAt.After(response.Grant.Payload.ExpiresAt) || !authority(response.Grant, executiongrant.CheckpointResumeDisposalPrepareScope, request.SHA256(), executiongrant.CheckpointResumeDisposalPrepareMaxLifetime) {
				return errors.New("invalid disposal preparation authority")
			}
			// Outer Intent is never cleared: any earlier mutation remains uncertain.
			// Exact same-command repair is recorded independently by CP and helper.
			state.Request = &request
			state.Preparation = nil
			state.ExecutionIntent = false
			if err := save(); err != nil {
				return err
			}
			prep, err := runtime.ResumeDisposalPrepare(ctx, socket, request, response.Grant)
			if err != nil {
				return err
			}
			if !prep.ValidFor(q) || prep.RequestSHA256 != request.SHA256() || !prep.ExpiresAt.Equal(request.ExpiresAt) || prep.PreparedAt.Before(request.IssuedAt) || !time.Now().Before(prep.ExpiresAt) {
				return errors.New("invalid disposal preparation")
			}
			state.Preparation = &prep
			if err = save(); err != nil {
				return err
			}
		}
		execution := hostruntime.CheckpointResumeDisposalExecution{Command: q, Preparation: *state.Preparation}
		var response struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/resume-disposal-authorize", execution, &response); err != nil {
			return err
		}
		if !authority(response.Grant, executiongrant.CheckpointResumeDisposalScope, execution.SHA256(), executiongrant.CheckpointMaxLifetime) {
			return errors.New("invalid disposal execution authority")
		}
		s.Intent = true
		state.ExecutionIntent = true
		if err := save(); err != nil {
			return err
		}
		result, err := runtime.ResumeDisposalExecute(ctx, socket, execution, response.Grant)
		if err != nil {
			// CKP-18: a refused, late or lost response does not decide the
			// outcome. One lookup in this delivery adopts the durable receipt of
			// exactly this execution; without one the execution stays uncertain
			// and nothing more runs in this delivery.
			if result, err = lookupAfterLostResponse(err, func() (hostruntime.CheckpointResumeDisposalResult, bool, error) {
				return runtime.ResumeDisposalLookup(ctx, socket, q)
			}, execution.AcceptsResult); err != nil {
				return err
			}
		} else if !execution.AcceptsResult(result) {
			return errors.New("invalid disposal execution receipt")
		}
		state.Result = &result
		if err = save(); err != nil {
			return err
		}
	}

	var ack struct {
		Disposal *machines.ResumeDisposalOperation `json:"disposal"`
		Replayed bool                              `json:"replayed"`
	}
	if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/resume-disposal-complete", state.Result, &ack); err != nil {
		return err
	}
	if ack.Disposal == nil || ack.Disposal.OperationID != q.OperationID || ack.Disposal.CheckpointID != s.CheckpointID || ack.Disposal.Command.SHA256() != q.SHA256() || !sameCheckpointJSON(ack.Disposal.Result, state.Result) {
		return errors.New("invalid disposal completion acknowledgement")
	}
	s.Completed = true
	return save()
}
