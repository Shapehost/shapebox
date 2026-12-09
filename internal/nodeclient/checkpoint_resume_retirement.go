package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"time"
)

// A stable retirement command is the journal identity. Preparation sessions may
// expire; their authority never changes which failed attempt is being retired.
// Persist execution intent before calling the helper and receipt before delivery.
type resumeRetirementState struct {
	Command         hostruntime.CheckpointResumeRetirementCommand             `json:"command"`
	Request         *hostruntime.CheckpointResumeRetirementPreparationRequest `json:"request,omitempty"`
	Preparation     *hostruntime.CheckpointResumeRetirementPreparation        `json:"preparation,omitempty"`
	ExecutionIntent bool                                                      `json:"execution_intent,omitempty"`
	Result          *hostruntime.CheckpointResumeRetirementResult             `json:"result,omitempty"`
	// Refusal is the helper's durable refusal of this command (CKP-103). It is
	// adopted only before any execution authority, so it never coexists with
	// an execution intent or a result.
	Refusal *hostruntime.CheckpointResumeRetirementRefusal `json:"refusal,omitempty"`
}

func (s checkpointState) validResumeRetirement() bool {
	r := s.ResumeRetirement
	if r == nil || s.Version != 1 || !r.Command.Valid() || s.SHA256 != r.Command.SHA256() || s.CheckpointID != r.Command.Resume.Manifest.CheckpointID {
		return false
	}
	// Disallow every other checkpoint phase payload, including future additions.
	rest := s
	rest.ResumeRetirement = nil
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
	if r.Refusal != nil && (r.Result != nil || r.ExecutionIntent || s.Intent || !r.Refusal.ValidFor(r.Command)) {
		return false
	}
	return !s.Completed || r.Result != nil || r.Refusal != nil
}

func (c *Client) flushResumeRetirement(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid resume retirement journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	runtime, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	state := s.ResumeRetirement
	q := state.Command
	if socket == "" || node != q.Resume.Manifest.Source.NodeID {
		return errors.New("retirement helper unavailable")
	}
	save := func() error { return c.saveCheckpoint(s) }
	if state.Refusal != nil {
		return c.settleResumeRetirementRefusal(ctx, s, node)
	}
	if state.Result == nil {
		if runtime.ResumeRetirementLookup == nil {
			return errors.New("retirement lookup unavailable")
		}
		result, found, err := runtime.ResumeRetirementLookup(ctx, socket, q)
		if err != nil {
			return err
		}
		if found {
			if !result.ValidFor(q) {
				return errors.New("invalid retirement lookup")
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
		if runtime.ResumeRetirementPrepare == nil || runtime.ResumeRetirementExecute == nil {
			return errors.New("retirement runtime unavailable")
		}
		if state.Preparation == nil || !time.Now().Before(state.Preparation.ExpiresAt) {
			var response struct {
				Request hostruntime.CheckpointResumeRetirementPreparationRequest `json:"request"`
				Grant   executiongrant.Grant                                     `json:"grant"`
			}
			if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/resume-retirement-prepare-authorize", map[string]string{"checkpoint_id": s.CheckpointID, "command_sha256": s.SHA256}, &response); err != nil {
				return err
			}
			request := response.Request
			if !request.ValidAt(time.Now().UTC()) || request.Command.SHA256() != s.SHA256 || request.ExpiresAt.After(response.Grant.Payload.ExpiresAt) || !authority(response.Grant, executiongrant.CheckpointResumeRetirementPrepareScope, request.SHA256(), executiongrant.CheckpointResumeRetirementPrepareMaxLifetime) {
				return errors.New("invalid retirement preparation authority")
			}
			// Outer Intent is never cleared: any earlier mutation remains uncertain.
			// Exact same-command repair is recorded independently by CP and helper.
			state.Request = &request
			state.Preparation = nil
			state.ExecutionIntent = false
			if err := save(); err != nil {
				return err
			}
			prep, err := runtime.ResumeRetirementPrepare(ctx, socket, request, response.Grant)
			if err != nil {
				refusal, err := resumeRetirementRefusal(ctx, err, runtime, socket, q, s.Intent)
				if err != nil {
					return err
				}
				state.Refusal = &refusal
				if err = save(); err != nil {
					return err
				}
				return c.settleResumeRetirementRefusal(ctx, s, node)
			}
			if !prep.ValidFor(q) || prep.RequestSHA256 != request.SHA256() || !prep.ExpiresAt.Equal(request.ExpiresAt) || prep.PreparedAt.Before(request.IssuedAt) || !time.Now().Before(prep.ExpiresAt) {
				return errors.New("invalid retirement preparation")
			}
			state.Preparation = &prep
			if err = save(); err != nil {
				return err
			}
		}
		execution := hostruntime.CheckpointResumeRetirementExecution{Command: q, Preparation: *state.Preparation}
		var response struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/resume-retirement-authorize", execution, &response); err != nil {
			return err
		}
		if !authority(response.Grant, executiongrant.CheckpointResumeRetirementScope, execution.SHA256(), executiongrant.CheckpointMaxLifetime) {
			return errors.New("invalid retirement execution authority")
		}
		s.Intent = true
		state.ExecutionIntent = true
		if err := save(); err != nil {
			return err
		}
		result, err := runtime.ResumeRetirementExecute(ctx, socket, execution, response.Grant)
		if err != nil {
			// CKP-18: a refused, late or lost response does not decide the
			// outcome. One lookup in this delivery adopts the durable receipt of
			// exactly this execution; without one the execution stays uncertain
			// and nothing more runs in this delivery.
			if result, err = lookupAfterLostResponse(err, func() (hostruntime.CheckpointResumeRetirementResult, bool, error) {
				return runtime.ResumeRetirementLookup(ctx, socket, q)
			}, execution.AcceptsResult); err != nil {
				return err
			}
		} else if !execution.AcceptsResult(result) {
			return errors.New("invalid retirement execution receipt")
		}
		state.Result = &result
		if err = save(); err != nil {
			return err
		}
	}
	var ack struct {
		Checkpoint *machines.CheckpointOperation `json:"checkpoint"`
		Replayed   bool                          `json:"replayed"`
	}
	if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/resume-retirement-complete", state.Result, &ack); err != nil {
		return err
	}
	if ack.Checkpoint == nil || ack.Checkpoint.ID != s.CheckpointID || ack.Checkpoint.NodeID != node || !sameCheckpointJSON(ack.Checkpoint.ResumeRetirementReceipt, state.Result) {
		return errors.New("invalid retirement completion acknowledgement")
	}
	// Keep the durable receipt retryable until the superseded resume journal
	// is durably removed. A crash here must replay acknowledgement and cleanup.
	records, err := c.readCheckpoints()
	if err != nil {
		return err
	}
	if err := c.compactCheckpointRecords(records, func(old checkpointState) bool {
		return old.Phase == "resume" && old.Resume != nil && old.Resume.CheckpointResume != nil && old.Resume.CheckpointResume.SHA256() == q.Resume.SHA256() && old.ResumeResult == nil
	}); err != nil {
		return err
	}
	s.Completed = true
	return save()
}

// resumeRetirementRefusal decides whether a failed preparation is the
// helper's durable refusal of exactly command q (CKP-103). A typed refusal in
// the preparation response is adopted when it binds q. Any other failure gets
// exactly one refusal lookup in this delivery, as after a lost response
// (CKP-18): only a durable refusal of q is adopted, and otherwise the
// preparation error is returned unchanged. Once any execution authority was
// obtained (intent), no refusal is adopted: the control plane settles only a
// retirement that never received one, and its completion path stays the exit.
func resumeRetirementRefusal(ctx context.Context, prepareErr error, runtime CheckpointRuntime, socket string, q hostruntime.CheckpointResumeRetirementCommand, intent bool) (hostruntime.CheckpointResumeRetirementRefusal, error) {
	var zero hostruntime.CheckpointResumeRetirementRefusal
	if intent {
		return zero, prepareErr
	}
	var refused *hostruntime.CheckpointResumeRetirementRefusedError
	if errors.As(prepareErr, &refused) {
		if !refused.Refusal.Result.ValidFor(q) {
			return zero, errors.Join(prepareErr, errors.New("invalid retirement refusal"))
		}
		return refused.Refusal.Result, nil
	}
	if runtime.ResumeRetirementRefusalLookup == nil {
		return zero, prepareErr
	}
	return lookupAfterLostResponse(prepareErr, func() (hostruntime.CheckpointResumeRetirementRefusal, bool, error) {
		return runtime.ResumeRetirementRefusalLookup(ctx, socket, q)
	}, func(r hostruntime.CheckpointResumeRetirementRefusal) bool { return r.ValidFor(q) })
}

// settleResumeRetirementRefusal delivers the journaled refusal to the control
// plane, which settles the admitted retirement back to resuming without
// releasing anything. The superseded resume journal is kept: the attempt is
// still claimed. A lost ACK is replayed exactly.
func (c *Client) settleResumeRetirementRefusal(ctx context.Context, s checkpointState, node string) error {
	refusal := s.ResumeRetirement.Refusal
	var ack struct {
		Checkpoint *machines.CheckpointOperation `json:"checkpoint"`
		Replayed   bool                          `json:"replayed"`
	}
	if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/resume-retirement-refuse", refusal, &ack); err != nil {
		return err
	}
	if ack.Checkpoint == nil || ack.Checkpoint.ID != s.CheckpointID || ack.Checkpoint.NodeID != node || ack.Checkpoint.ResumeRetirementReceipt != nil || !sameCheckpointJSON(ack.Checkpoint.ResumeRetirementRefusal, refusal) {
		return errors.New("invalid retirement refusal acknowledgement")
	}
	s.Completed = true
	return c.saveCheckpoint(s)
}
