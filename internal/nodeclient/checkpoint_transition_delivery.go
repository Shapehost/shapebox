package nodeclient

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"time"
)

// DeliverTransitionRecovery delivers only the selected CP-admitted recovery operation.
// It does not admit work, launch a runtime, or reconcile unrelated operations.
func (c *Client) DeliverTransitionRecovery(ctx context.Context, phase, operation, hash string) error {
	validHex := func(s string, n int) bool {
		b, e := hex.DecodeString(s)
		return e == nil && len(b) == n && hex.EncodeToString(b) == s
	}
	if !validHex(operation, 16) || !validHex(hash, 32) {
		return errors.New("exact transition operation and command hash required")
	}
	if !ValidTransitionRecoveryPhase(phase) {
		return errors.New("invalid transition recovery phase")
	}
	c.checkpointMu.Lock()
	defer c.checkpointMu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	c.mu.Lock()
	open, node := c.lock != nil, c.state.NodeID
	identityErr := c.validateIssued(issuedIdentity{NodeID: node, CertificatePEM: string(c.state.CertificatePEM), CAPEM: string(c.nodeCA)}, c.state.KeyPEM)
	c.mu.Unlock()
	if !open || len(node) != 32 || identityErr != nil {
		return errors.New("installed node identity required")
	}
	records, e := c.readCheckpointInventoryMode(false, false)
	if e != nil {
		return e
	}
	var matched *checkpointState
	for _, s := range records {
		n, _, op, _ := s.binding()
		if n != node {
			return errors.New("foreign checkpoint journal")
		}
		if s.Phase == phase && op == operation {
			if matched != nil || s.SHA256 != hash {
				return errors.New("transition recovery identity conflict")
			}
			copy := s
			matched = &copy
		}
	}
	if matched != nil {
		return c.flushCheckpoint(ctx, *matched)
	}
	if len(records) >= 16 {
		return errors.New("transition recovery journal retention bound")
	}
	var s checkpointState
	switch phase {

	case "transition-cleanup":
		var response struct {
			Execution hostruntime.TransitionCleanupExecution `json:"execution"`
			Grant     executiongrant.Grant                   `json:"grant"`
		}
		if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-cleanup-authorize", map[string]string{"operation_id": operation, "command_sha256": hash}, &response); e != nil {
			return e
		}
		x := response.Execution
		q := x.Command
		g := response.Grant.Payload
		if !x.Valid() || q.OperationID != operation || q.SHA256() != hash || q.NodeID != node || g.Scope != executiongrant.CheckpointTransitionCleanupScope || g.CommandSHA256 != x.SHA256() || g.NodeID != node || g.NodeGenerationSHA256 != q.NodeGenerationSHA256 || g.OperationID != operation || x.ExpiresAt.After(g.ExpiresAt) || !time.Now().Before(x.ExpiresAt) {
			return errors.New("invalid transition command authority")
		}
		s = checkpointState{Version: 1, Phase: phase, CheckpointID: q.Checkpoints[0].CheckpointID, SHA256: hash, TransitionCleanup: &transitionCleanupState{Command: &q}}

	case "transition-observation":
		var response struct {
			Request hostruntime.TransitionOwnershipObservationRequest `json:"request"`
			Grant   executiongrant.Grant                              `json:"grant"`
		}
		if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-ownership-observation-authorize", map[string]string{"challenge_id": operation, "request_sha256": hash}, &response); e != nil {
			return e
		}
		q := response.Request
		g := response.Grant.Payload
		if !q.ValidAt(time.Now().UTC()) || q.ChallengeID != operation || q.SHA256() != hash || q.Resume.Command.Manifest.Source.NodeID != node || g.Scope != executiongrant.CheckpointTransitionOwnershipObservationScope || g.CommandSHA256 != hash || g.NodeID != node || g.NodeGenerationSHA256 != q.Resume.Command.Identity.NodeGenerationSHA256 || g.OperationID != q.Resume.Command.Identity.OperationID || q.ExpiresAt.After(g.ExpiresAt) {
			return errors.New("invalid observation selection")
		}
		s = checkpointState{Version: 1, Phase: phase, CheckpointID: q.Resume.Command.Manifest.CheckpointID, SHA256: hash, TransitionObservation: &transitionObservationState{Request: &q}}
	case "transition-collect":
		var response struct {
			Execution hostruntime.TransitionCollectExecution `json:"execution"`
			Grant     executiongrant.Grant                   `json:"grant"`
		}
		if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-collect-authorize", map[string]string{"operation_id": operation, "command_sha256": hash}, &response); e != nil {
			return e
		}
		x := response.Execution
		q := x.Command
		g := response.Grant.Payload
		if !x.Valid() || q.OperationID != operation || q.SHA256() != hash || q.Resume.Command.Manifest.Source.NodeID != node || g.Scope != executiongrant.CheckpointTransitionCollectScope || g.CommandSHA256 != x.SHA256() || g.NodeID != node || g.NodeGenerationSHA256 != q.Resume.Command.Identity.NodeGenerationSHA256 || g.OperationID != operation || x.ExpiresAt.After(g.ExpiresAt) || !time.Now().Before(x.ExpiresAt) {
			return errors.New("invalid transition command authority")
		}
		s = checkpointState{Version: 1, Phase: phase, CheckpointID: q.Resume.Command.Manifest.CheckpointID, SHA256: hash, TransitionCollect: &transitionCollectState{Command: &q}}
	case "transition-ambiguous":
		var response struct {
			Request hostruntime.TransitionAmbiguousPreparationRequest `json:"request"`
			Grant   executiongrant.Grant                              `json:"grant"`
		}
		if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-ambiguous-prepare-authorize", map[string]string{"operation_id": operation, "command_sha256": hash}, &response); e != nil {
			return e
		}
		q := response.Request
		g := response.Grant.Payload
		if !q.ValidAt(time.Now().UTC()) || q.Command.OperationID != operation || q.Command.SHA256() != hash || q.Command.Execution.Request.Command.Manifest.Source.NodeID != node || g.Scope != executiongrant.CheckpointTransitionAmbiguousPrepareScope || g.CommandSHA256 != q.SHA256() || g.NodeID != node || g.NodeGenerationSHA256 != q.Command.Execution.Request.Command.Identity.NodeGenerationSHA256 || g.OperationID != operation || q.ExpiresAt.After(g.ExpiresAt) {
			return errors.New("invalid transition recovery preparation authority")
		}
		s = checkpointState{Version: 1, Phase: phase, CheckpointID: q.Command.Execution.Request.Command.Manifest.CheckpointID, SHA256: hash, TransitionAmbiguous: &transitionAmbiguousState{Command: q.Command}}
	case "transition-terminal":
		var response struct {
			Request hostruntime.TransitionTerminalPreparationRequest `json:"request"`
			Grant   executiongrant.Grant                             `json:"grant"`
		}
		if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-terminal-prepare-authorize", map[string]string{"operation_id": operation, "command_sha256": hash}, &response); e != nil {
			return e
		}
		q := response.Request
		g := response.Grant.Payload
		if !q.ValidAt(time.Now().UTC()) || q.Command.OperationID != operation || q.Command.SHA256() != hash || q.Command.Resume.Manifest.Source.NodeID != node || g.Scope != executiongrant.CheckpointTransitionTerminalPrepareScope || g.CommandSHA256 != q.SHA256() || g.NodeID != node || g.NodeGenerationSHA256 != q.Command.Resume.Identity.NodeGenerationSHA256 || g.OperationID != operation || q.ExpiresAt.After(g.ExpiresAt) {
			return errors.New("invalid transition recovery preparation authority")
		}
		s = checkpointState{Version: 1, Phase: phase, CheckpointID: q.Command.Resume.Manifest.CheckpointID, SHA256: hash, TransitionTerminal: &transitionTerminalState{Command: q.Command}}
	case "transition-disposal":
		var response struct {
			Request hostruntime.TransitionDisposalPreparationRequest `json:"request"`
			Grant   executiongrant.Grant                             `json:"grant"`
		}
		if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-disposal-prepare-authorize", map[string]string{"operation_id": operation, "command_sha256": hash}, &response); e != nil {
			return e
		}
		q := response.Request
		g := response.Grant.Payload
		if !q.ValidAt(time.Now().UTC()) || q.Command.OperationID != operation || q.Command.SHA256() != hash || q.Command.Retirement.Command.Resume.Manifest.Source.NodeID != node || g.Scope != executiongrant.CheckpointTransitionDisposalPrepareScope || g.CommandSHA256 != q.SHA256() || g.NodeID != node || g.NodeGenerationSHA256 != q.Command.Retirement.Command.Resume.Identity.NodeGenerationSHA256 || g.OperationID != operation || q.ExpiresAt.After(g.ExpiresAt) {
			return errors.New("invalid transition recovery preparation authority")
		}
		s = checkpointState{Version: 1, Phase: phase, CheckpointID: q.Command.Retirement.Command.Resume.Manifest.CheckpointID, SHA256: hash, TransitionDisposal: &transitionDisposalState{Command: q.Command}}
	case "transition-ambiguous-disposal":
		var response struct {
			Request hostruntime.TransitionAmbiguousDisposalPreparationRequest `json:"request"`
			Grant   executiongrant.Grant                                      `json:"grant"`
		}
		if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-ambiguous-disposal-prepare-authorize", map[string]string{"operation_id": operation, "command_sha256": hash}, &response); e != nil {
			return e
		}
		q := response.Request
		g := response.Grant.Payload
		if !q.ValidAt(time.Now().UTC()) || q.Command.OperationID != operation || q.Command.SHA256() != hash || q.Command.Retirement.Command.Execution.Request.Command.Manifest.Source.NodeID != node || g.Scope != executiongrant.CheckpointTransitionAmbiguousDisposalPrepareScope || g.CommandSHA256 != q.SHA256() || g.NodeID != node || g.NodeGenerationSHA256 != q.Command.Retirement.Command.Execution.Request.Command.Identity.NodeGenerationSHA256 || g.OperationID != operation || q.ExpiresAt.After(g.ExpiresAt) {
			return errors.New("invalid transition recovery preparation authority")
		}
		s = checkpointState{Version: 1, Phase: phase, CheckpointID: q.Command.Retirement.Command.Execution.Request.Command.Manifest.CheckpointID, SHA256: hash, TransitionAmbiguousDisposal: &transitionAmbiguousDisposalState{Command: q.Command}}
	case "transition-predecessor-disposal":
		var response struct {
			Request hostruntime.TransitionPredecessorDisposalPreparationRequest `json:"request"`
			Grant   executiongrant.Grant                                        `json:"grant"`
		}
		if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/transition-predecessor-disposal-prepare-authorize", map[string]string{"operation_id": operation, "command_sha256": hash}, &response); e != nil {
			return e
		}
		q := response.Request
		g := response.Grant.Payload
		if !q.ValidAt(time.Now().UTC()) || q.Command.OperationID != operation || q.Command.SHA256() != hash || q.Command.Transition.Manifest.Source.NodeID != node || g.Scope != executiongrant.CheckpointTransitionPredecessorDisposalPrepareScope || g.CommandSHA256 != q.SHA256() || g.NodeID != node || g.NodeGenerationSHA256 != q.Command.Transition.Identity.NodeGenerationSHA256 || g.OperationID != operation || q.ExpiresAt.After(g.ExpiresAt) {
			return errors.New("invalid transition recovery preparation authority")
		}
		s = checkpointState{Version: 1, Phase: phase, CheckpointID: q.Command.Transition.Manifest.CheckpointID, SHA256: hash, TransitionPredecessorDisposal: &transitionPredecessorDisposalState{Command: q.Command}}
	}
	if !s.valid() {
		return errors.New("invalid transition recovery journal")
	}
	if e = c.saveCheckpoint(s); e != nil {
		return e
	}
	return c.flushCheckpoint(ctx, s)
}

// ValidTransitionRecoveryPhase is shared by explicit CLI and installed delivery.
func ValidTransitionRecoveryPhase(phase string) bool {
	switch phase {
	case "transition-observation", "transition-collect", "transition-cleanup", "transition-ambiguous", "transition-terminal", "transition-disposal", "transition-ambiguous-disposal", "transition-predecessor-disposal":
		return true
	default:
		return false
	}
}
