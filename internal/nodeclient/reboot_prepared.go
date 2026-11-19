package nodeclient

import (
	"context"
	"errors"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"time"
)

// ExecutePreparedRebootRetirement does not fall back to the one-shot path.
func (c *Client) ExecutePreparedRebootRetirement(ctx context.Context, operation string,
	prepare func(context.Context, string, hostruntime.RebootRetirementExecution) (hostruntime.RebootPreparation, error),
	commit func(context.Context, string, hostruntime.RebootPreparedCommit) (hostruntime.RebootRetirementResult, error)) (hostruntime.RebootRetirementResult, error) {
	var empty hostruntime.RebootRetirementResult
	c.mu.Lock()
	socket, node := c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	if socket == "" || node == "" || prepare == nil || commit == nil {
		return empty, errors.New("recovery helper unavailable")
	}
	var authority hostruntime.RebootRetirementExecution
	if e := c.postBounded(ctx, "/v1/nodes/recovery/prepare-authorize", map[string]string{"operation_id": operation}, &authority, true, 16384, 2*hostruntime.MaxRebootContractBytes); e != nil {
		return empty, e
	}
	// Step 2 gate (design §7): typed refusal of version 3 authority.
	if e := hostruntime.RebootRetirementV3Refusal(authority.Command, authority.Graph); e != nil {
		return empty, e
	}
	if !authority.Command.ValidFor(authority.Graph) || authority.Command.OperationID != operation || authority.Command.Registration.NodeID != node || authority.Grant.Payload.Scope != executiongrant.RebootPreparationScope {
		return empty, errors.New("invalid preparation authority")
	}
	preparationCtx, cancel := context.WithDeadline(ctx, authority.Grant.Payload.ExpiresAt)
	prepared, e := prepare(preparationCtx, socket, authority)
	cancel()
	if e != nil {
		return empty, e
	}
	if !prepared.ValidFor(authority.Command, authority.Graph) || !time.Now().Before(prepared.ExpiresAt) {
		return empty, errors.New("invalid prepared inventory")
	}
	finalCtx, cancel := context.WithDeadline(ctx, prepared.ExpiresAt)
	defer cancel()
	var final hostruntime.RebootRetirementExecution
	if e = c.postBounded(finalCtx, "/v1/nodes/recovery/prepared-authorize", prepared, &final, true, 16384, 2*hostruntime.MaxRebootContractBytes); e != nil {
		return empty, e
	}
	if !final.Command.ValidFor(final.Graph) || final.Command.SHA256For(final.Graph) != authority.Command.SHA256For(authority.Graph) || !prepared.ValidFor(final.Command, final.Graph) || final.Grant.Payload.Scope != executiongrant.RebootPreparedRetirementScope {
		return empty, errors.New("invalid prepared retirement authority")
	}
	result, e := commit(finalCtx, socket, hostruntime.RebootPreparedCommit{Preparation: prepared, Grant: final.Grant})
	if e != nil {
		return empty, e
	}
	if !result.ValidFor(authority.Command, authority.Graph) {
		return empty, errors.New("invalid prepared retirement receipt")
	}
	var out struct {
		State string `json:"state"`
	}
	// Completion carries existing immutable evidence, no new execution authority.
	if e = c.postBounded(ctx, "/v1/nodes/recovery/complete", struct {
		OperationID string                             `json:"operation_id"`
		Result      hostruntime.RebootRetirementResult `json:"result"`
	}{operation, result}, &out, true, 2*hostruntime.MaxRebootContractBytes, 65536); e != nil {
		return empty, e
	}
	if out.State != "compute_retired_storage_held" {
		return empty, errors.New("invalid recovery completion")
	}
	return result, nil
}
