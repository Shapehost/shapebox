package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

// Keep the command in exactly one place: a completed receipt embeds it. This
// preserves the bounded journal even for maximal full-cleanup graphs.
type transitionCleanupState struct {
	Command *hostruntime.TransitionCleanupCommand `json:"command,omitempty"`
	Result  *hostruntime.TransitionCleanupResult  `json:"result,omitempty"`
}

func (s *transitionCleanupState) command() hostruntime.TransitionCleanupCommand {
	if s.Result != nil {
		return s.Result.Command
	}
	if s.Command != nil {
		return *s.Command
	}
	return hostruntime.TransitionCleanupCommand{}
}
func (s checkpointState) validTransitionCleanup() bool {
	v := s.TransitionCleanup
	if v == nil || s.Version != 1 || v.Command == nil && v.Result == nil || v.Command != nil && v.Result != nil {
		return false
	}
	q := v.command()
	if !q.Valid() || s.SHA256 != q.SHA256() || s.CheckpointID != q.Checkpoints[0].CheckpointID || v.Result != nil && (!s.Intent || !v.Result.ValidFor(q)) || s.Completed && v.Result == nil {
		return false
	}
	rest := s
	rest.TransitionCleanup = nil
	rest.Version = 0
	rest.Phase = ""
	rest.CheckpointID = ""
	rest.SHA256 = ""
	rest.Intent = false
	rest.Completed = false
	return rest == (checkpointState{})
}
func (c *Client) flushTransitionCleanup(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid transition journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	runtime, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	v := s.TransitionCleanup
	q := v.command()
	if socket == "" || node != q.NodeID {
		return errors.New("transition helper unavailable")
	}
	save := func() error { return c.saveCheckpoint(s) }
	if v.Result == nil {
		if runtime.TransitionCleanupLookup == nil {
			return errors.New("transition lookup unavailable")
		}
		result, found, e := runtime.TransitionCleanupLookup(ctx, socket, q)
		if e != nil {
			return e
		}
		if found {
			if !result.ValidFor(q) {
				return errors.New("invalid transition lookup result")
			}
			s.Intent = true
			v.Result = &result
			v.Command = nil
			if e = save(); e != nil {
				return e
			}
		}
	}
	if v.Result == nil {
		if runtime.TransitionCleanupExecute == nil {
			return errors.New("transition runtime unavailable")
		}
		var response struct {
			Execution hostruntime.TransitionCleanupExecution `json:"execution"`
			Grant     executiongrant.Grant                   `json:"grant"`
		}
		if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-cleanup-authorize", map[string]string{"operation_id": q.OperationID, "command_sha256": s.SHA256}, &response); e != nil {
			return e
		}
		x, g := response.Execution, response.Grant.Payload
		now := time.Now().UTC()
		if !x.Valid() || x.Command.SHA256() != s.SHA256 || now.Before(x.IssuedAt) || !now.Before(x.ExpiresAt) || x.ExpiresAt.After(g.ExpiresAt) || g.Scope != executiongrant.CheckpointTransitionCleanupScope || g.CommandSHA256 != x.SHA256() || g.NodeID != node || g.NodeGenerationSHA256 != q.NodeGenerationSHA256 || g.OperationID != q.OperationID || g.IssuedAt.After(now.Add(5*time.Second)) || !now.Before(g.ExpiresAt) || g.ExpiresAt.Sub(g.IssuedAt) > executiongrant.CheckpointMaxLifetime {
			return errors.New("invalid transition authority")
		}
		s.Intent = true
		if e := save(); e != nil {
			return e
		}
		result, e := runtime.TransitionCleanupExecute(ctx, socket, x, response.Grant)
		if e != nil {
			// CKP-18: a refused, late or lost response does not decide the
			// outcome. One lookup in this delivery adopts the durable receipt of
			// exactly this execution; without one the execution stays uncertain
			// and nothing more runs in this delivery.
			if result, e = lookupAfterLostResponse(e, func() (hostruntime.TransitionCleanupResult, bool, error) {
				return runtime.TransitionCleanupLookup(ctx, socket, q)
			}, x.AcceptsResult); e != nil {
				return e
			}
		} else if !x.AcceptsResult(result) {
			return errors.New("invalid transition execution receipt")
		}
		v.Result = &result
		v.Command = nil
		if e = save(); e != nil {
			return e
		}
	}

	var ack struct {
		OperationID   string                               `json:"operation_id"`
		CommandSHA256 string                               `json:"command_sha256"`
		Result        *hostruntime.TransitionCleanupResult `json:"result"`
		Replayed      bool                                 `json:"replayed"`
	}
	if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-cleanup-complete", v.Result, &ack); e != nil {
		return e
	}
	if ack.OperationID != q.OperationID || ack.CommandSHA256 != s.SHA256 || !sameCheckpointJSON(ack.Result, v.Result) {
		return errors.New("invalid transition acknowledgement")
	}

	s.Completed = true
	return save()
}
