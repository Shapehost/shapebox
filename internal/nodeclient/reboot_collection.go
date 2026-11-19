package nodeclient

import (
	"context"
	"errors"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// ExecuteRebootCollection runs only the explicitly supplied immutable CP
// collection operation. The node reports its own fresh helper generation, the
// CP binds the grant to it, and the helper journal is authoritative across a
// lost response: retrying replays the same receipt, never a second deletion.
func (c *Client) ExecuteRebootCollection(ctx context.Context, operation string, observe func(context.Context, string) (hostruntime.GenerationObservation, error), execute func(context.Context, string, hostruntime.RebootCollectionExecution) (hostruntime.RebootCollectionResult, error)) (hostruntime.RebootCollectionResult, error) {
	var empty hostruntime.RebootCollectionResult
	c.mu.Lock()
	socket, node := c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	if socket == "" || node == "" || observe == nil || execute == nil {
		return empty, errors.New("recovery helper unavailable")
	}
	current, e := observe(ctx, socket)
	if e != nil {
		return empty, e
	}
	if !current.Valid() {
		return empty, errors.New("invalid recovery generation")
	}
	var authority hostruntime.RebootCollectionExecution
	input := struct {
		OperationID string                            `json:"operation_id"`
		Current     hostruntime.GenerationObservation `json:"current_generation"`
	}{operation, current}
	if e = c.postBounded(ctx, "/v1/nodes/recovery/collection/authorize", input, &authority, true, 65536, 2*hostruntime.MaxRebootContractBytes); e != nil {
		return empty, e
	}
	// Step 2 gate (design §7): typed refusal of version 3 authority.
	if e := hostruntime.RebootCollectionV3Refusal(authority.Command, authority.Graph); e != nil {
		return empty, e
	}
	if !authority.Valid() || authority.Command.OperationID != operation || authority.Command.Registration.NodeID != node || authority.Grant.Payload.NodeGenerationSHA256 != current.SHA256 {
		return empty, errors.New("invalid collection authority")
	}
	result, e := execute(ctx, socket, authority)
	if e != nil {
		return empty, e
	}
	if !result.ValidFor(authority.Command, authority.Graph) {
		return empty, errors.New("invalid collection receipt")
	}
	var out struct {
		State string `json:"state"`
	}
	if e = c.postBounded(ctx, "/v1/nodes/recovery/collection/complete", struct {
		OperationID string                             `json:"operation_id"`
		Result      hostruntime.RebootCollectionResult `json:"result"`
	}{operation, result}, &out, true, 2*hostruntime.MaxRebootContractBytes, 65536); e != nil {
		return empty, e
	}
	if out.State != "storage_collected_holds_released" {
		return empty, errors.New("invalid collection completion")
	}
	return result, nil
}

// RebootCollectionReceipt retrieves committed CP evidence only.
func (c *Client) RebootCollectionReceipt(ctx context.Context, operation string) (hostruntime.RebootCollectionResult, error) {
	var out hostruntime.RebootCollectionResult
	if e := c.postBounded(ctx, "/v1/nodes/recovery/collection/receipt", map[string]string{"operation_id": operation}, &out, true, 16384, 2*hostruntime.MaxRebootContractBytes); e != nil {
		return hostruntime.RebootCollectionResult{}, e
	}
	if out.Version != 1 || out.CommandSHA256 == "" {
		return hostruntime.RebootCollectionResult{}, errors.New("invalid historical collection receipt")
	}
	return out, nil
}
