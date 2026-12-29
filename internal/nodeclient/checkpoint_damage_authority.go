package nodeclient

import (
	"context"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// Return the next cursor even for a held writer. No execution grant is
// fetched while reading a command or waiting for the helper to verify disks.
func (c *Client) nextDamageRecovery(ctx context.Context, after string) (string, *hostruntime.CheckpointDamageRecoveryCommand, error) {
	if after != "" && !qualificationHex32.MatchString(after) {
		return after, nil, errors.New("invalid recovery cursor")
	}
	var out struct {
		Recovery *machines.DamageRecoveryDelivery `json:"recovery"`
	}
	if err := c.postBounded(ctx, "/v1/nodes/checkpoints/damage-recovery-next", map[string]string{"after": after}, &out, true, 1024, 128<<10); err != nil {
		return after, nil, err
	}
	d := out.Recovery
	if d == nil {
		return "", nil, nil
	}
	if !qualificationHex32.MatchString(d.OperationID) || d.OperationID <= after {
		return after, nil, errors.New("invalid recovery order")
	}
	cmd := d.Command
	if cmd == nil {
		return d.OperationID, nil, nil
	}
	if !cmd.Valid() || cmd.Candidate.Identity.OperationID != d.OperationID || cmd.Candidate.Fence.Command.Resume().Manifest.Source.NodeID != c.nodeID() {
		return d.OperationID, nil, errors.New("invalid recovery command")
	}
	return d.OperationID, cmd, nil
}

// Bind the callback to the original command before crossing the helper
// boundary. A substituted challenge must not reach the signer. Each
// invocation fetches a fresh grant. Only the helper verifies live trust.
func (c *Client) damageGrantRequester(cmd hostruntime.CheckpointDamageRecoveryCommand) func(context.Context, string, string, string) (executiongrant.Grant, error) {
	hash := cmd.SHA256()
	id := cmd.Candidate.Identity
	m := cmd.Candidate.Fence.Command.Resume().Manifest
	issued := cmd.Candidate.IssuedAt
	return func(ctx context.Context, operation, digest, challenge string) (executiongrant.Grant, error) {
		var zero executiongrant.Grant
		if !executiongrant.ValidDamageChallenge(challenge) || hash == "" || operation != id.OperationID || digest != hash || m.Source.NodeID != c.nodeID() {
			return zero, executiongrant.ErrInvalid
		}
		ctx, cancel := context.WithTimeout(ctx, executiongrant.CheckpointMaxLifetime)
		defer cancel()
		var out struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		in := map[string]string{"damage_challenge": challenge, "checkpoint_id": m.CheckpointID, "operation_id": operation, "command_sha256": hash}
		if err := c.post(ctx, "/v1/nodes/checkpoints/damage-recovery-authorize", in, &out, true); err != nil {
			return zero, err
		}
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		p := out.Grant.Payload
		expected := executiongrant.Payload{DamageChallenge: challenge, Version: 1, Scope: executiongrant.CheckpointDamageRecoveryScope, KeyID: p.KeyID, CommandSHA256: hash, NodeID: m.Source.NodeID, NodeGenerationSHA256: id.NodeGenerationSHA256, OperationID: operation, IssuedAt: p.IssuedAt, ExpiresAt: p.ExpiresAt}
		now := time.Now()
		if p != expected || !qualificationHex64.MatchString(p.KeyID) || out.Grant.Signature == "" || p.IssuedAt.Before(issued) || now.Before(p.IssuedAt) || !now.Before(p.ExpiresAt) || p.ExpiresAt.Sub(p.IssuedAt) > executiongrant.CheckpointMaxLifetime {
			return zero, executiongrant.ErrInvalid
		}
		return out.Grant, nil
	}
}
