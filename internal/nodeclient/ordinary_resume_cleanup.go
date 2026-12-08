package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

// A stable ordinary cleanup command is the journal identity. Preparation sessions may
// expire; their authority never changes which failed attempt is being recovered.
// Persist execution intent before calling the helper and receipt before delivery.
type ordinaryResumeCleanupState struct {
	SelectedRepair    hostruntime.OrdinaryResumeCleanupRepair        `json:"selected_repair"`
	PriorPreparations []hostruntime.OrdinaryResumeCleanupPreparation `json:"prior_preparations,omitempty"`

	RemoteResultSHA256 string                                               `json:"remote_result_sha256,omitempty"`
	Command            hostruntime.OrdinaryResumeCleanupCommand             `json:"command"`
	Request            *hostruntime.OrdinaryResumeCleanupPreparationRequest `json:"request,omitempty"`
	Preparation        *hostruntime.OrdinaryResumeCleanupPreparation        `json:"preparation,omitempty"`
	ExecutionIntent    bool                                                 `json:"execution_intent,omitempty"`
	Result             *hostruntime.OrdinaryResumeCleanupResult             `json:"result,omitempty"`
}

func (s checkpointState) validOrdinaryResumeCleanup() bool {
	r := s.OrdinaryResumeCleanup
	if r == nil || s.Version != 1 || !r.Command.Valid() || s.SHA256 != r.Command.SHA256() || s.CheckpointID != r.Command.Disposal.Command.Recovery.Command.Resume.Manifest.CheckpointID {
		return false
	}
	// Disallow every other checkpoint phase payload, including future additions.
	rest := s
	rest.OrdinaryResumeCleanup = nil
	rest.Version = 0
	rest.Phase = ""
	rest.CheckpointID = ""
	rest.SHA256 = ""
	rest.Intent = false
	rest.Completed = false
	if rest != (checkpointState{}) {
		return false
	}

	if !r.SelectedRepair.ValidFor(r.Command) || len(r.PriorPreparations) > 16 {
		return false
	}
	seen := map[string]bool{}
	for _, p := range r.PriorPreparations {
		e := hostruntime.OrdinaryResumeCleanupExecution{Command: r.Command, Preparation: p}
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
	if r.RemoteResultSHA256 != "" && (len(r.RemoteResultSHA256) != 64 || (r.Result != nil && r.Result.SHA256() != r.RemoteResultSHA256)) {
		return false
	}

	if s.Intent && !r.ExecutionIntent && r.Result == nil && (r.SelectedRepair.IsZero() || len(r.PriorPreparations) == 0) {
		return false
	}
	return !s.Completed || r.Result != nil
}

func (c *Client) flushOrdinaryResumeCleanup(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid ordinary resume cleanup journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	runtime, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	state := s.OrdinaryResumeCleanup
	q := state.Command
	if socket == "" || node != q.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID {
		return errors.New("ordinary cleanup helper unavailable")
	}
	save := func() error { return c.saveCheckpoint(s) }
	// adopt records the helper's durable receipt. The receipt, not the order
	// in which a response or deadline arrives, decides the cleanup outcome, and
	// it must match an execution this journal recorded.
	adopt := func() (bool, error) {
		if runtime.OrdinaryResumeCleanupLookup == nil {
			return false, errors.New("ordinary cleanup lookup unavailable")
		}
		result, found, err := runtime.OrdinaryResumeCleanupLookup(ctx, socket, q)
		if err != nil || !found {
			return false, err
		}
		if state.ExecutionIntent || len(state.PriorPreparations) > 0 {
			accepted := state.ExecutionIntent && (hostruntime.OrdinaryResumeCleanupExecution{Command: q, Preparation: *state.Preparation}).AcceptsResult(result)
			for _, p := range state.PriorPreparations {
				prior := hostruntime.OrdinaryResumeCleanupExecution{Command: q, Preparation: p}
				accepted = accepted || prior.AcceptsResult(result)
			}
			if !accepted && !state.SelectedRepair.IsZero() {
				accepted = result.ExecutionSHA256 == state.SelectedRepair.PriorExecutionSHA256 && result.ValidFor(q)
			}
			if !accepted {
				return false, errors.New("lookup differs from recorded cleanup execution history")
			}
		}
		if !result.ValidFor(q) || state.RemoteResultSHA256 != "" && result.SHA256() != state.RemoteResultSHA256 {
			return false, errors.New("invalid ordinary cleanup lookup")
		}
		s.Intent = true
		state.Result = &result
		return true, save()
	}
	if state.Result == nil {
		if _, err := adopt(); err != nil {
			return err
		}
	}
	authority := func(g executiongrant.Grant, scope, hash string, limit time.Duration) bool {
		p := g.Payload
		now := time.Now()
		return p.Scope == scope && p.CommandSHA256 == hash && p.NodeID == node && p.NodeGenerationSHA256 == q.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256 && p.OperationID == cleanupGrantOperation(q, state.SelectedRepair) && now.Before(p.ExpiresAt) && !p.IssuedAt.After(now.Add(5*time.Second)) && p.ExpiresAt.After(p.IssuedAt) && p.ExpiresAt.Sub(p.IssuedAt) <= limit
	}
	if state.Result == nil {
		if state.ExecutionIntent || state.RemoteResultSHA256 != "" {
			return errors.New("ordinary cleanup execution uncertain; receipt lookup required before further action")
		}
		if runtime.OrdinaryResumeCleanupPrepare == nil || runtime.OrdinaryResumeCleanupExecute == nil {
			return errors.New("ordinary cleanup runtime unavailable")
		}
		if state.Preparation == nil || !time.Now().Before(state.Preparation.ExpiresAt) {
			var response struct {
				Request hostruntime.OrdinaryResumeCleanupPreparationRequest `json:"request"`
				Grant   executiongrant.Grant                                `json:"grant"`
			}
			if err := c.checkpointPost(ctx, cleanupPrepareRoute(state.SelectedRepair), map[string]string{"operation_id": cleanupGrantOperation(q, state.SelectedRepair), "command_sha256": s.SHA256}, &response); err != nil {
				return err
			}
			request := response.Request
			if !request.ValidAt(time.Now().UTC()) || request.Command.SHA256() != s.SHA256 || request.Repair != state.SelectedRepair || request.ExpiresAt.After(response.Grant.Payload.ExpiresAt) || !request.ValidAt(response.Grant.Payload.IssuedAt) || !authority(response.Grant, executiongrant.OrdinaryResumeCleanupPrepareScope, request.SHA256(), executiongrant.OrdinaryResumeCleanupPrepareMaxLifetime) {
				return errors.New("invalid ordinary cleanup preparation authority")
			}
			// Only preparation may be renewed. An execution intent never reaches
			// this branch unless lookup recovered its durable terminal result.
			state.Request = &request
			state.Preparation = nil
			state.ExecutionIntent = false
			if err := save(); err != nil {
				return err
			}
			prep, err := runtime.OrdinaryResumeCleanupPrepare(ctx, socket, request, response.Grant)
			if err != nil {
				return err
			}
			if !prep.ValidFor(q) || prep.Repair != state.SelectedRepair || prep.RequestSHA256 != request.SHA256() || !prep.ExpiresAt.Equal(request.ExpiresAt) || prep.PreparedAt.Before(request.IssuedAt) || !time.Now().Before(prep.ExpiresAt) {
				return errors.New("invalid ordinary cleanup preparation")
			}
			state.Preparation = &prep
			if err = save(); err != nil {
				return err
			}
		}
		execution := hostruntime.OrdinaryResumeCleanupExecution{Command: q, Preparation: *state.Preparation}
		var response struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		if err := c.checkpointPost(ctx, cleanupAuthorizeRoute(state.SelectedRepair), execution, &response); err != nil {
			return err
		}
		if !authority(response.Grant, executiongrant.OrdinaryResumeCleanupScope, execution.SHA256(), executiongrant.CheckpointMaxLifetime) {
			return errors.New("invalid ordinary cleanup execution authority")
		}
		s.Intent = true
		if err := c.ordinaryCleanupJournalCapacity(s, execution); err != nil {
			return err
		}
		state.ExecutionIntent = true
		if err := save(); err != nil {
			return err
		}
		result, err := runtime.OrdinaryResumeCleanupExecute(ctx, socket, execution, response.Grant)
		if err != nil {
			// CKP-18: a refused, late or lost response does not decide the
			// outcome. The helper serializes lookup after execution, so one
			// lookup now returns the durable receipt if the cleanup committed.
			// Without one the intent stays uncertain and is never re-executed.
			found, lookupErr := adopt()
			if lookupErr != nil {
				return errors.Join(err, lookupErr)
			}
			if !found {
				return err
			}
		} else {
			if !execution.AcceptsResult(result) || result.CompletedAt.Before(response.Grant.Payload.IssuedAt) || !result.CompletedAt.Before(response.Grant.Payload.ExpiresAt) {
				return errors.New("invalid ordinary cleanup execution receipt")
			}
			state.Result = &result
			if err = save(); err != nil {
				return err
			}
		}
	}
	var ack struct {
		Recovery hostruntime.OrdinaryResumeCleanupResult `json:"cleanup"`
		Replayed bool                                    `json:"replayed"`
	}
	if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-cleanup-complete", state.Result, &ack); err != nil {
		return err
	}
	if !ack.Recovery.ValidFor(q) || !sameCheckpointJSON(ack.Recovery, state.Result) {
		return errors.New("invalid ordinary cleanup completion acknowledgement")
	}
	// Preserve the failed resume and all unrelated records. Allocation release
	// does not authorize deleting historical evidence from the node journal.
	s.Completed = true
	return save()
}

func cleanupGrantOperation(c hostruntime.OrdinaryResumeCleanupCommand, r hostruntime.OrdinaryResumeCleanupRepair) string {
	if !r.IsZero() {
		return r.OperationID
	}
	return c.OperationID
}
func cleanupPrepareRoute(r hostruntime.OrdinaryResumeCleanupRepair) string {
	if !r.IsZero() {
		return "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-prepare-authorize"
	}
	return "/v1/nodes/checkpoints/ordinary-resume-cleanup-prepare-authorize"
}
func cleanupAuthorizeRoute(r hostruntime.OrdinaryResumeCleanupRepair) string {
	if !r.IsZero() {
		return "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-authorize"
	}
	return "/v1/nodes/checkpoints/ordinary-resume-cleanup-authorize"
}
