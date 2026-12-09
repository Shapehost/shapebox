package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"time"
)

type transitionObservationState struct {
	Request *hostruntime.TransitionOwnershipObservationRequest `json:"request,omitempty"`
	Result  *hostruntime.TransitionOwnershipObservationResult  `json:"result,omitempty"`
}

func (s *transitionObservationState) request() hostruntime.TransitionOwnershipObservationRequest {
	if s.Result != nil {
		return s.Result.Request
	}
	if s.Request != nil {
		return *s.Request
	}
	return hostruntime.TransitionOwnershipObservationRequest{}
}
func (s checkpointState) validTransitionObservation() bool {
	v := s.TransitionObservation
	if v == nil || s.Version != 1 || v.Request == nil && v.Result == nil || v.Request != nil && v.Result != nil {
		return false
	}
	q := v.request()
	if !q.Valid() || s.SHA256 != q.SHA256() || s.CheckpointID != q.Resume.Command.Manifest.CheckpointID || v.Result != nil && (!s.Intent || !v.Result.ValidFor(q)) || s.Completed && v.Result == nil {
		return false
	}
	rest := s
	rest.TransitionObservation = nil
	rest.Version = 0
	rest.Phase = ""
	rest.CheckpointID = ""
	rest.SHA256 = ""
	rest.Intent = false
	rest.Completed = false
	return rest == (checkpointState{})
}
func (c *Client) flushTransitionObservation(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid observation journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	runtime, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	v := s.TransitionObservation
	q := v.request()
	command := q.Resume.Command
	if socket == "" || node != command.Manifest.Source.NodeID {
		return errors.New("observation helper unavailable")
	}
	if v.Result == nil {
		if runtime.TransitionObservation == nil {
			return errors.New("observation runtime unavailable")
		}
		var response struct {
			Request hostruntime.TransitionOwnershipObservationRequest `json:"request"`
			Grant   executiongrant.Grant                              `json:"grant"`
		}
		if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-ownership-observation-authorize", map[string]string{"challenge_id": q.ChallengeID, "request_sha256": s.SHA256}, &response); e != nil {
			return e
		}
		g := response.Grant.Payload
		now := time.Now().UTC()
		if !response.Request.ValidAt(now) || response.Request.SHA256() != s.SHA256 || g.Scope != executiongrant.CheckpointTransitionOwnershipObservationScope || g.CommandSHA256 != s.SHA256 || g.NodeID != node || g.NodeGenerationSHA256 != command.Identity.NodeGenerationSHA256 || g.OperationID != command.Identity.OperationID || q.ExpiresAt.After(g.ExpiresAt) || g.IssuedAt.After(now.Add(5*time.Second)) || !now.Before(g.ExpiresAt) || g.ExpiresAt.Sub(g.IssuedAt) > executiongrant.CheckpointMaxLifetime {
			return errors.New("invalid ownership observation authority")
		}
		s.Intent = true
		if e := c.saveCheckpoint(s); e != nil {
			return e
		}
		result, e := runtime.TransitionObservation(ctx, socket, q, response.Grant)
		if e != nil {
			return e
		}
		if !result.ValidFor(q) {
			return errors.New("invalid ownership observation result")
		}
		v.Result = &result
		v.Request = nil
		if e = c.saveCheckpoint(s); e != nil {
			return e
		}
	}
	var ack struct {
		ChallengeID  string `json:"challenge_id"`
		ResultSHA256 string `json:"result_sha256"`
		Replayed     bool   `json:"replayed"`
	}
	if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-ownership-observation-complete", v.Result, &ack); e != nil {
		return e
	}
	if ack.ChallengeID != q.ChallengeID || ack.ResultSHA256 != v.Result.SHA256() {
		return errors.New("invalid observation acknowledgement")
	}
	s.Completed = true
	return c.saveCheckpoint(s)
}
