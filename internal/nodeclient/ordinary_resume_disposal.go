package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

// A stable ordinary disposal command is the journal identity. Preparation sessions may
// expire; their authority never changes which failed attempt is being recovered.
// Persist execution intent before calling the helper and receipt before delivery.
type ordinaryResumeDisposalState struct {
	SelectedRepair  hostruntime.OrdinaryResumeDisposalRepair      `json:"selected_repair"`
	PriorExecutions []hostruntime.OrdinaryResumeDisposalExecution `json:"prior_executions,omitempty"`

	RemoteResult    *hostruntime.OrdinaryResumeDisposalResult             `json:"remote_result,omitempty"`
	Command         hostruntime.OrdinaryResumeDisposalCommand             `json:"command"`
	Request         *hostruntime.OrdinaryResumeDisposalPreparationRequest `json:"request,omitempty"`
	Preparation     *hostruntime.OrdinaryResumeDisposalPreparation        `json:"preparation,omitempty"`
	ExecutionIntent bool                                                  `json:"execution_intent,omitempty"`
	Result          *hostruntime.OrdinaryResumeDisposalResult             `json:"result,omitempty"`
}

func (s checkpointState) validOrdinaryResumeDisposal() bool {
	r := s.OrdinaryResumeDisposal
	if r == nil || s.Version != 1 || !r.Command.Valid() || s.SHA256 != r.Command.SHA256() || s.CheckpointID != r.Command.Recovery.Command.Resume.Manifest.CheckpointID {
		return false
	}
	// Disallow every other checkpoint phase payload, including future additions.
	rest := s
	rest.OrdinaryResumeDisposal = nil
	rest.Version = 0
	rest.Phase = ""
	rest.CheckpointID = ""
	rest.SHA256 = ""
	rest.Intent = false
	rest.Completed = false
	if rest != (checkpointState{}) {
		return false
	}

	if !r.SelectedRepair.ValidFor(r.Command) || len(r.PriorExecutions) > 16 {
		return false
	}
	seen := map[string]bool{}
	for _, e := range r.PriorExecutions {
		if !e.Valid() || e.Command.SHA256() != s.SHA256 || seen[e.SHA256()] {
			return false
		}
		seen[e.SHA256()] = true
	}
	if r.Request != nil && (!r.Request.Valid() || r.Request.Command.SHA256() != s.SHA256 || r.Request.Repair != r.SelectedRepair) {
		return false
	}
	if r.Preparation != nil && (r.Request == nil || !r.Preparation.ValidFor(r.Command) || r.Preparation.Repair != r.SelectedRepair || r.Preparation.RequestSHA256 != r.Request.SHA256() || !r.Preparation.ExpiresAt.Equal(r.Request.ExpiresAt) || r.Preparation.PreparedAt.Before(r.Request.IssuedAt)) {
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
	if r.RemoteResult != nil && (!r.RemoteResult.ValidFor(r.Command) || r.Result != nil && !sameCheckpointJSON(r.RemoteResult, r.Result)) {
		return false
	}
	if s.Intent && !r.ExecutionIntent && r.Result == nil && (r.SelectedRepair.IsZero() || len(r.PriorExecutions) == 0) {
		return false
	}
	return !s.Completed || r.Result != nil
}

func (c *Client) flushOrdinaryResumeDisposal(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid ordinary resume disposal journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	runtime, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	state := s.OrdinaryResumeDisposal
	q := state.Command
	if socket == "" || node != q.Recovery.Command.Resume.Manifest.Source.NodeID {
		return errors.New("ordinary disposal helper unavailable")
	}
	save := func() error { return c.saveCheckpoint(s) }
	if state.Result == nil {
		if runtime.OrdinaryResumeDisposalLookup == nil {
			return errors.New("ordinary disposal lookup unavailable")
		}
		result, found, err := runtime.OrdinaryResumeDisposalLookup(ctx, socket, q)
		if err != nil {
			return err
		}
		if found {
			if state.ExecutionIntent || len(state.PriorExecutions) > 0 {
				accepted := state.ExecutionIntent && (hostruntime.OrdinaryResumeDisposalExecution{Command: q, Preparation: *state.Preparation}).AcceptsResult(result)
				for _, prior := range state.PriorExecutions {
					accepted = accepted || prior.AcceptsResult(result)
				}
				if !accepted && !state.SelectedRepair.IsZero() {
					accepted = result.ExecutionSHA256 == state.SelectedRepair.PriorExecutionSHA256 && result.ValidFor(q)
				}
				if !accepted {
					return errors.New("lookup differs from recorded disposal execution history")
				}
			}
			if !result.ValidFor(q) || state.RemoteResult != nil && !sameCheckpointJSON(result, state.RemoteResult) {
				return errors.New("invalid ordinary disposal lookup")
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
		return p.Scope == scope && p.CommandSHA256 == hash && p.NodeID == node && p.NodeGenerationSHA256 == q.Recovery.Command.Resume.Identity.NodeGenerationSHA256 && p.OperationID == disposalGrantOperation(q, state.SelectedRepair) && now.Before(p.ExpiresAt) && !p.IssuedAt.After(now.Add(5*time.Second)) && p.ExpiresAt.After(p.IssuedAt) && p.ExpiresAt.Sub(p.IssuedAt) <= limit
	}
	if state.Result == nil {
		if state.ExecutionIntent || state.RemoteResult != nil {
			return errors.New("ordinary disposal execution uncertain; receipt lookup required before further action")
		}
		if runtime.OrdinaryResumeDisposalPrepare == nil || runtime.OrdinaryResumeDisposalExecute == nil {
			return errors.New("ordinary disposal runtime unavailable")
		}
		if state.Preparation == nil || !time.Now().Before(state.Preparation.ExpiresAt) {
			var response struct {
				Request hostruntime.OrdinaryResumeDisposalPreparationRequest `json:"request"`
				Grant   executiongrant.Grant                                 `json:"grant"`
			}
			if err := c.checkpointPost(ctx, disposalPrepareRoute(state.SelectedRepair), map[string]string{"operation_id": disposalGrantOperation(q, state.SelectedRepair), "command_sha256": s.SHA256}, &response); err != nil {
				return err
			}
			request := response.Request
			if !request.ValidAt(time.Now().UTC()) || request.Command.SHA256() != s.SHA256 || request.Repair != state.SelectedRepair || request.ExpiresAt.After(response.Grant.Payload.ExpiresAt) || !request.ValidAt(response.Grant.Payload.IssuedAt) || !authority(response.Grant, executiongrant.OrdinaryResumeDisposalPrepareScope, request.SHA256(), executiongrant.OrdinaryResumeDisposalPrepareMaxLifetime) {
				return errors.New("invalid ordinary disposal preparation authority")
			}
			// Only preparation may be renewed. An execution intent never reaches
			// this branch unless lookup recovered its durable terminal result.
			state.Request = &request
			state.Preparation = nil
			state.ExecutionIntent = false
			if err := save(); err != nil {
				return err
			}
			prep, err := runtime.OrdinaryResumeDisposalPrepare(ctx, socket, request, response.Grant)
			if err != nil {
				return err
			}
			if !prep.ValidFor(q) || prep.Repair != state.SelectedRepair || prep.RequestSHA256 != request.SHA256() || !prep.ExpiresAt.Equal(request.ExpiresAt) || prep.PreparedAt.Before(request.IssuedAt) || !time.Now().Before(prep.ExpiresAt) {
				return errors.New("invalid ordinary disposal preparation")
			}
			state.Preparation = &prep
			if err = save(); err != nil {
				return err
			}
		}
		execution := hostruntime.OrdinaryResumeDisposalExecution{Command: q, Preparation: *state.Preparation}
		var response struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		if err := c.checkpointPost(ctx, disposalAuthorizeRoute(state.SelectedRepair), execution, &response); err != nil {
			return err
		}
		if !authority(response.Grant, executiongrant.OrdinaryResumeDisposalScope, execution.SHA256(), executiongrant.CheckpointMaxLifetime) {
			return errors.New("invalid ordinary disposal execution authority")
		}
		s.Intent = true
		state.ExecutionIntent = true
		if err := save(); err != nil {
			return err
		}
		result, err := runtime.OrdinaryResumeDisposalExecute(ctx, socket, execution, response.Grant)
		if err != nil {
			// CKP-18: a refused, late or lost response does not decide the
			// outcome. One lookup in this delivery adopts the durable receipt of
			// exactly this execution; without one the execution stays uncertain
			// and nothing more runs in this delivery.
			if result, err = lookupAfterLostResponse(err, func() (hostruntime.OrdinaryResumeDisposalResult, bool, error) {
				return runtime.OrdinaryResumeDisposalLookup(ctx, socket, q)
			}, execution.AcceptsResult); err != nil {
				return err
			}
		} else if !execution.AcceptsResult(result) || result.CompletedAt.Before(response.Grant.Payload.IssuedAt) || !result.CompletedAt.Before(response.Grant.Payload.ExpiresAt) {
			return errors.New("invalid ordinary disposal execution receipt")
		}
		state.Result = &result
		if err = save(); err != nil {
			return err
		}
	}
	var ack struct {
		Recovery hostruntime.OrdinaryResumeDisposalResult `json:"disposal"`
		Replayed bool                                     `json:"replayed"`
	}
	if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-disposal-complete", state.Result, &ack); err != nil {
		return err
	}
	if !ack.Recovery.ValidFor(q) || !sameCheckpointJSON(ack.Recovery, state.Result) {
		return errors.New("invalid ordinary disposal completion acknowledgement")
	}
	// Preserve the failed resume and all unrelated records. This receipt is not
	// disposal/accounting authority and must not erase historical evidence.
	s.Completed = true
	return save()
}

func disposalGrantOperation(c hostruntime.OrdinaryResumeDisposalCommand, r hostruntime.OrdinaryResumeDisposalRepair) string {
	if !r.IsZero() {
		return r.OperationID
	}
	return c.OperationID
}
func disposalPrepareRoute(r hostruntime.OrdinaryResumeDisposalRepair) string {
	if !r.IsZero() {
		return "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-prepare-authorize"
	}
	return "/v1/nodes/checkpoints/ordinary-resume-disposal-prepare-authorize"
}
func disposalAuthorizeRoute(r hostruntime.OrdinaryResumeDisposalRepair) string {
	if !r.IsZero() {
		return "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-authorize"
	}
	return "/v1/nodes/checkpoints/ordinary-resume-disposal-authorize"
}
