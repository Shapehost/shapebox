package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

type ordinaryRecoveryRepairState struct {
	Command         hostruntime.OrdinaryResumeRecoveryRepairCommand             `json:"command"`
	Request         *hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest `json:"request,omitempty"`
	Preparation     *hostruntime.OrdinaryResumeRecoveryRepairPreparation        `json:"preparation,omitempty"`
	ExecutionIntent bool                                                        `json:"execution_intent,omitempty"`
	Result          *hostruntime.OrdinaryResumeRecoveryRepairResult             `json:"result,omitempty"`
	RemoteResult    *hostruntime.OrdinaryResumeRecoveryRepairResult             `json:"remote_result,omitempty"`
	Terminal        *hostruntime.OrdinaryResumeRecoveryResult                   `json:"terminal,omitempty"`
	Resolved        *hostruntime.OrdinaryResumeRecoveryResult                   `json:"resolved,omitempty"`
}

func (s checkpointState) validOrdinaryRecoveryRepair() bool {
	r := s.OrdinaryRecoveryRepair
	if r == nil || s.Version != 1 || !r.Command.Valid() || s.SHA256 != r.Command.SHA256() || s.CheckpointID != r.Command.Command.Resume.Manifest.CheckpointID {
		return false
	}
	rest := s
	rest.OrdinaryRecoveryRepair = nil
	rest.Version = 0
	rest.Phase = ""
	rest.CheckpointID = ""
	rest.SHA256 = ""
	rest.Intent = false
	rest.Completed = false
	if rest != (checkpointState{}) {
		return false
	}
	if r.Request != nil && (!r.Request.Valid() || r.Request.Repair.SHA256() != s.SHA256) {
		return false
	}
	if r.Preparation != nil && (r.Request == nil || !r.Preparation.ValidFor(r.Command) || r.Preparation.RequestSHA256 != r.Request.SHA256() || r.Preparation.Preparation.RequestSHA256 != r.Request.Request.SHA256() || !r.Preparation.Preparation.ExpiresAt.Equal(r.Request.Request.ExpiresAt) || r.Preparation.Preparation.PreparedAt.Before(r.Request.Request.IssuedAt)) {
		return false
	}
	if r.ExecutionIntent && (!s.Intent || r.Preparation == nil) {
		return false
	}
	if r.Result != nil && (!s.Intent || !r.Result.ValidFor(r.Command) || r.Resolved != nil) {
		return false
	}
	if r.RemoteResult != nil && (!r.RemoteResult.ValidFor(r.Command) || r.Result != nil && !sameCheckpointJSON(r.RemoteResult, r.Result)) {
		return false
	}
	if r.Terminal != nil && !r.Terminal.ValidFor(r.Command.Command) {
		return false
	}
	if r.Resolved != nil && (!s.Intent || !r.Resolved.ValidFor(r.Command.Command) || r.Terminal != nil && !sameCheckpointJSON(r.Resolved, r.Terminal)) {
		return false
	}
	if s.Intent && !r.ExecutionIntent && r.Result == nil && r.Resolved == nil {
		return false
	}
	return !s.Completed || r.Result != nil || r.Resolved != nil
}
func (c *Client) flushOrdinaryRecoveryRepair(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid ordinary repair journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	runtime, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	r := s.OrdinaryRecoveryRepair
	q := r.Command
	if socket == "" || node != q.Command.Resume.Manifest.Source.NodeID {
		return errors.New("repair helper unavailable")
	}
	save := func() error { return c.saveCheckpoint(s) }
	if r.Result == nil && r.Resolved == nil {
		if runtime.OrdinaryResumeRecoveryLookup == nil || runtime.OrdinaryRecoveryRepairLookup == nil {
			return errors.New("repair terminal lookup unavailable")
		}
		terminal, found, err := runtime.OrdinaryResumeRecoveryLookup(ctx, socket, q.Command)
		if err != nil {
			return err
		}
		if found {
			if !terminal.ValidFor(q.Command) || r.Terminal != nil && !sameCheckpointJSON(terminal, r.Terminal) {
				return errors.New("invalid original terminal receipt")
			}
			result, repaired, err := runtime.OrdinaryRecoveryRepairLookup(ctx, socket, q)
			if err != nil {
				return err
			}
			if repaired {
				if !result.ValidFor(q) || !sameCheckpointJSON(result.Recovery, terminal) || r.RemoteResult != nil && !sameCheckpointJSON(r.RemoteResult, result) {
					return errors.New("repair receipt binding differs")
				}
				if r.ExecutionIntent && !(hostruntime.OrdinaryResumeRecoveryRepairExecution{Repair: q, Preparation: *r.Preparation}).AcceptsResult(result) {
					return errors.New("repair receipt differs from recorded execution")
				}
				r.Result = &result
			} else {
				if r.RemoteResult != nil {
					return errors.New("known repair result unavailable")
				}
				if r.ExecutionIntent && (hostruntime.OrdinaryResumeRecoveryRepairExecution{Repair: q, Preparation: *r.Preparation}).OrdinaryExecution().AcceptsResult(terminal) {
					return errors.New("repair execution provenance missing")
				}
				// A prior generation's terminal result wins. The CP verifies its immutable
				// actually-issued authority; this is reporting, never a new repair grant.
				r.Resolved = &terminal
			}
			s.Intent = true
			if err = save(); err != nil {
				return err
			}
		} else if r.Terminal != nil || r.RemoteResult != nil {
			return errors.New("known terminal receipt missing from protected helper")
		}
	}
	authority := func(g executiongrant.Grant, scope, hash string, limit time.Duration) bool {
		p := g.Payload
		now := time.Now()
		return p.Scope == scope && p.CommandSHA256 == hash && p.OperationID == q.RepairID && p.NodeID == node && p.NodeGenerationSHA256 == q.Command.Resume.Identity.NodeGenerationSHA256 && now.Before(p.ExpiresAt) && !p.IssuedAt.After(now.Add(5*time.Second)) && p.ExpiresAt.After(p.IssuedAt) && p.ExpiresAt.Sub(p.IssuedAt) <= limit
	}
	if r.Result == nil && r.Resolved == nil {
		if r.ExecutionIntent {
			return errors.New("repair execution uncertain; new explicitly authorized repair generation required")
		}
		if runtime.OrdinaryRecoveryRepairPrepare == nil || runtime.OrdinaryRecoveryRepairExecute == nil {
			return errors.New("repair runtime unavailable")
		}
		if r.Preparation == nil || !time.Now().Before(r.Preparation.Preparation.ExpiresAt) {
			var response struct {
				Request hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest `json:"request"`
				Grant   executiongrant.Grant                                       `json:"grant"`
			}
			if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-prepare-authorize", map[string]string{"repair_id": q.RepairID, "command_sha256": q.SHA256()}, &response); err != nil {
				return err
			}
			request := response.Request
			if !request.ValidAt(time.Now().UTC()) || request.Repair.SHA256() != q.SHA256() || !request.ValidAt(response.Grant.Payload.IssuedAt) || request.Request.ExpiresAt.After(response.Grant.Payload.ExpiresAt) || !authority(response.Grant, executiongrant.OrdinaryResumeRecoveryRepairPrepareScope, request.SHA256(), executiongrant.OrdinaryResumeRecoveryPrepareMaxLifetime) {
				return errors.New("invalid repair preparation authority")
			}
			r.Request = &request
			r.Preparation = nil
			if err := save(); err != nil {
				return err
			}
			prep, err := runtime.OrdinaryRecoveryRepairPrepare(ctx, socket, request, response.Grant)
			if err != nil {
				return err
			}
			if !prep.ValidFor(q) || prep.RequestSHA256 != request.SHA256() || prep.Preparation.RequestSHA256 != request.Request.SHA256() || !prep.Preparation.ExpiresAt.Equal(request.Request.ExpiresAt) || prep.Preparation.PreparedAt.Before(request.Request.IssuedAt) || !time.Now().Before(prep.Preparation.ExpiresAt) {
				return errors.New("invalid repair preparation")
			}
			r.Preparation = &prep
			if err = save(); err != nil {
				return err
			}
		}
		execution := hostruntime.OrdinaryResumeRecoveryRepairExecution{Repair: q, Preparation: *r.Preparation}
		var response struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-authorize", execution, &response); err != nil {
			return err
		}
		if !authority(response.Grant, executiongrant.OrdinaryResumeRecoveryRepairScope, execution.SHA256(), executiongrant.CheckpointMaxLifetime) {
			return errors.New("invalid repair execution authority")
		}
		s.Intent = true
		r.ExecutionIntent = true
		if err := save(); err != nil {
			return err
		}
		result, err := runtime.OrdinaryRecoveryRepairExecute(ctx, socket, execution, response.Grant)
		if err != nil {
			// CKP-18: a refused, late or lost response does not decide the
			// outcome. One lookup in this delivery adopts the durable receipt of
			// exactly this execution; without one the execution stays uncertain
			// and nothing more runs in this delivery.
			if result, err = lookupAfterLostResponse(err, func() (hostruntime.OrdinaryResumeRecoveryRepairResult, bool, error) {
				return runtime.OrdinaryRecoveryRepairLookup(ctx, socket, q)
			}, execution.AcceptsResult); err != nil {
				return err
			}
		} else if !execution.AcceptsResult(result) || result.Recovery.CompletedAt.Before(response.Grant.Payload.IssuedAt) || !result.Recovery.CompletedAt.Before(response.Grant.Payload.ExpiresAt) {
			return errors.New("invalid repair execution receipt")
		}
		r.Result = &result
		if err = save(); err != nil {
			return err
		}
	}
	if r.Resolved != nil {
		var ack struct {
			Recovery hostruntime.OrdinaryResumeRecoveryResult `json:"recovery"`
			Replayed bool                                     `json:"replayed"`
		}
		if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-recovery-complete", r.Resolved, &ack); err != nil {
			return err
		}
		if !ack.Recovery.ValidFor(q.Command) || !sameCheckpointJSON(ack.Recovery, r.Resolved) {
			return errors.New("invalid prior terminal acknowledgement")
		}
	} else {
		var ack struct {
			Repair   hostruntime.OrdinaryResumeRecoveryRepairResult `json:"repair"`
			Replayed bool                                           `json:"replayed"`
		}
		if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-complete", r.Result, &ack); err != nil {
			return err
		}
		if !ack.Repair.ValidFor(q) || !sameCheckpointJSON(ack.Repair, r.Result) {
			return errors.New("invalid repair acknowledgement")
		}
	}
	// Every original and earlier repair journal remains append-only evidence.
	s.Completed = true
	return save()
}
