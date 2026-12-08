package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

// A stable ordinary recovery command is the journal identity. Preparation sessions may
// expire; their authority never changes which failed attempt is being recovered.
// Persist execution intent before calling the helper and receipt before delivery.
type ordinaryResumeRecoveryState struct {
	RemoteResult    *hostruntime.OrdinaryResumeRecoveryResult             `json:"remote_result,omitempty"`
	Command         hostruntime.OrdinaryResumeRecoveryCommand             `json:"command"`
	Request         *hostruntime.OrdinaryResumeRecoveryPreparationRequest `json:"request,omitempty"`
	Preparation     *hostruntime.OrdinaryResumeRecoveryPreparation        `json:"preparation,omitempty"`
	ExecutionIntent bool                                                  `json:"execution_intent,omitempty"`
	Result          *hostruntime.OrdinaryResumeRecoveryResult             `json:"result,omitempty"`
}

func (s checkpointState) validOrdinaryResumeRecovery() bool {
	r := s.OrdinaryResumeRecovery
	if r == nil || s.Version != 1 || !r.Command.Valid() || s.SHA256 != r.Command.SHA256() || s.CheckpointID != r.Command.Resume.Manifest.CheckpointID {
		return false
	}
	// Disallow every other checkpoint phase payload, including future additions.
	rest := s
	rest.OrdinaryResumeRecovery = nil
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
	if r.RemoteResult != nil && (!r.RemoteResult.ValidFor(r.Command) || r.Result != nil && !sameCheckpointJSON(r.RemoteResult, r.Result)) {
		return false
	}
	if s.Intent && !r.ExecutionIntent && r.Result == nil {
		return false
	}
	return !s.Completed || r.Result != nil
}

func (c *Client) flushOrdinaryResumeRecovery(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid ordinary resume recovery journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	runtime, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	state := s.OrdinaryResumeRecovery
	q := state.Command
	if socket == "" || node != q.Resume.Manifest.Source.NodeID {
		return errors.New("ordinary recovery helper unavailable")
	}
	save := func() error { return c.saveCheckpoint(s) }
	if state.Result == nil {
		if runtime.OrdinaryResumeRecoveryLookup == nil {
			return errors.New("ordinary recovery lookup unavailable")
		}
		result, found, err := runtime.OrdinaryResumeRecoveryLookup(ctx, socket, q)
		if err != nil {
			return err
		}
		if found {
			if state.ExecutionIntent && !(hostruntime.OrdinaryResumeRecoveryExecution{Command: q, Preparation: *state.Preparation}).AcceptsResult(result) {
				return errors.New("lookup differs from recorded ordinary recovery execution")
			}
			if !result.ValidFor(q) || state.RemoteResult != nil && !sameCheckpointJSON(result, state.RemoteResult) {
				return errors.New("invalid ordinary recovery lookup")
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
		return p.Scope == scope && p.CommandSHA256 == hash && p.NodeID == node && p.NodeGenerationSHA256 == q.Resume.Identity.NodeGenerationSHA256 && p.OperationID == q.OperationID && now.Before(p.ExpiresAt) && !p.IssuedAt.After(now.Add(5*time.Second)) && p.ExpiresAt.After(p.IssuedAt) && p.ExpiresAt.Sub(p.IssuedAt) <= limit
	}
	if state.Result == nil {
		if state.ExecutionIntent || state.RemoteResult != nil {
			return errors.New("ordinary recovery execution uncertain; receipt lookup required before further action")
		}
		if runtime.OrdinaryResumeRecoveryPrepare == nil || runtime.OrdinaryResumeRecoveryExecute == nil {
			return errors.New("ordinary recovery runtime unavailable")
		}
		if state.Preparation == nil || !time.Now().Before(state.Preparation.ExpiresAt) {
			var response struct {
				Request hostruntime.OrdinaryResumeRecoveryPreparationRequest `json:"request"`
				Grant   executiongrant.Grant                                 `json:"grant"`
			}
			if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-recovery-prepare-authorize", map[string]string{"operation_id": q.OperationID, "command_sha256": s.SHA256}, &response); err != nil {
				return err
			}
			request := response.Request
			if !request.ValidAt(time.Now().UTC()) || request.Command.SHA256() != s.SHA256 || request.ExpiresAt.After(response.Grant.Payload.ExpiresAt) || !request.ValidAt(response.Grant.Payload.IssuedAt) || !authority(response.Grant, executiongrant.OrdinaryResumeRecoveryPrepareScope, request.SHA256(), executiongrant.OrdinaryResumeRecoveryPrepareMaxLifetime) {
				return errors.New("invalid ordinary recovery preparation authority")
			}
			// Only preparation may be renewed. An execution intent never reaches
			// this branch unless lookup recovered its durable terminal result.
			state.Request = &request
			state.Preparation = nil
			state.ExecutionIntent = false
			if err := save(); err != nil {
				return err
			}
			prep, err := runtime.OrdinaryResumeRecoveryPrepare(ctx, socket, request, response.Grant)
			if err != nil {
				return err
			}
			if !prep.ValidFor(q) || prep.RequestSHA256 != request.SHA256() || !prep.ExpiresAt.Equal(request.ExpiresAt) || prep.PreparedAt.Before(request.IssuedAt) || !time.Now().Before(prep.ExpiresAt) {
				return errors.New("invalid ordinary recovery preparation")
			}
			state.Preparation = &prep
			if err = save(); err != nil {
				return err
			}
		}
		execution := hostruntime.OrdinaryResumeRecoveryExecution{Command: q, Preparation: *state.Preparation}
		var response struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-recovery-authorize", execution, &response); err != nil {
			return err
		}
		if !authority(response.Grant, executiongrant.OrdinaryResumeRecoveryScope, execution.SHA256(), executiongrant.CheckpointMaxLifetime) {
			return errors.New("invalid ordinary recovery execution authority")
		}
		s.Intent = true
		state.ExecutionIntent = true
		if err := save(); err != nil {
			return err
		}
		result, err := runtime.OrdinaryResumeRecoveryExecute(ctx, socket, execution, response.Grant)
		if err != nil {
			// CKP-18: a refused, late or lost response does not decide the
			// outcome. One lookup in this delivery adopts the durable receipt of
			// exactly this execution; without one the execution stays uncertain
			// and nothing more runs in this delivery.
			if result, err = lookupAfterLostResponse(err, func() (hostruntime.OrdinaryResumeRecoveryResult, bool, error) {
				return runtime.OrdinaryResumeRecoveryLookup(ctx, socket, q)
			}, execution.AcceptsResult); err != nil {
				return err
			}
		} else if !execution.AcceptsResult(result) || result.CompletedAt.Before(response.Grant.Payload.IssuedAt) || !result.CompletedAt.Before(response.Grant.Payload.ExpiresAt) {
			return errors.New("invalid ordinary recovery execution receipt")
		}
		state.Result = &result
		if err = save(); err != nil {
			return err
		}
	}
	var ack struct {
		Recovery hostruntime.OrdinaryResumeRecoveryResult `json:"recovery"`
		Replayed bool                                     `json:"replayed"`
	}
	if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-recovery-complete", state.Result, &ack); err != nil {
		return err
	}
	if !ack.Recovery.ValidFor(q) || !sameCheckpointJSON(ack.Recovery, state.Result) {
		return errors.New("invalid ordinary recovery completion acknowledgement")
	}
	// Preserve the failed resume and all unrelated records. This receipt is not
	// disposal/accounting authority and must not erase historical evidence.
	s.Completed = true
	return save()
}
