package nodeclient

import (
	"context"
	"errors"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// CKP-10 slice S2 (docs/design/checkpoint-damaged-recovery.md §2.2): the
// node's delivery of a damage fence. The fence has its own queue
// (damage-fence-next), so a node or control plane without it never sees the
// other's records: a REV_S3 or S1 control plane answers 404 or 403 and the
// node does nothing, and a node without this code never asks. Nothing is
// journaled on the node (a proven fence only removes the fenced resume's
// result-less journal entry): the helper's fence is idempotent and its receipt is
// durable, so a lost CP acknowledgment is recovered by re-delivering the same
// command, which the helper answers with its own receipt (CKP-100), or by
// exactly one lookup after a lost helper response.

// checkpointDamageFenceAdvertised reports whether this node delivers damage
// fences: the helper fence, its lookup and a helper socket. The heartbeat
// then advertises machines.CheckpointDamageFenceCapability. The caller holds
// c.mu.
func (c *Client) checkpointDamageFenceAdvertised() bool {
	return c.checkpointRuntime.DamageFence != nil && c.checkpointRuntime.DamageFenceLookup != nil && c.cfg.HelperSocket != ""
}

type checkpointDamageFenceNext struct {
	Fence *machines.CheckpointDamageFenceOperation `json:"fence"`
}

// reconcileCheckpointDamageFence delivers at most one pending fence of this
// node. The caller holds checkpointMu; lifecycleMu is never taken.
func (c *Client) reconcileCheckpointDamageFence(ctx context.Context) error {
	c.mu.Lock()
	r, node, socket := c.checkpointRuntime, c.state.NodeID, c.cfg.HelperSocket
	c.mu.Unlock()
	if r.DamageFence == nil || r.DamageFenceLookup == nil || socket == "" {
		return nil
	}
	var next checkpointDamageFenceNext
	if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/damage-fence-next", struct{}{}, &next); e != nil {
		var refused *RequestError
		if errors.As(e, &refused) && (refused.Status == 404 || refused.Status == 403) {
			// A control plane without the route.
			return nil
		}
		return e
	}
	op := next.Fence
	if op == nil {
		return nil
	}
	cmd := op.Command
	resume := cmd.Resume()
	if !cmd.Valid() || resume.Manifest.Source.NodeID != node || op.NodeID != node || op.OperationID != cmd.OperationID || op.CheckpointID != resume.Manifest.CheckpointID || op.CommandSHA256 != cmd.SHA256() || op.Result != nil {
		return errors.New("invalid checkpoint damage fence delivery")
	}
	var auth struct {
		Grant executiongrant.Grant `json:"grant"`
	}
	if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/damage-fence-authorize", map[string]string{"checkpoint_id": op.CheckpointID, "command_sha256": op.CommandSHA256}, &auth); e != nil {
		return e
	}
	p := auth.Grant.Payload
	now := time.Now()
	if p.Scope != executiongrant.CheckpointDamageFenceScope || p.CommandSHA256 != op.CommandSHA256 || p.NodeID != node || p.NodeGenerationSHA256 != resume.Identity.NodeGenerationSHA256 || p.OperationID != cmd.OperationID || !now.Before(p.ExpiresAt) || p.IssuedAt.After(now.Add(5*time.Second)) || p.ExpiresAt.Sub(p.IssuedAt) > executiongrant.CheckpointMaxLifetime {
		return errors.New("checkpoint damage fence authority binding")
	}
	v, e := r.DamageFence(ctx, socket, cmd, auth.Grant)
	if e != nil {
		// CKP-18/CKP-100: a refused, late or lost response does not decide
		// the outcome. One lookup adopts the durable fence of exactly this
		// command; without one nothing more runs in this delivery.
		if v, e = lookupAfterLostResponse(e, func() (hostruntime.CheckpointDamageFenceResult, bool, error) {
			return r.DamageFenceLookup(ctx, socket, cmd)
		}, func(v hostruntime.CheckpointDamageFenceResult) bool { return v.ValidFor(cmd) }); e != nil {
			return e
		}
	} else if !v.ValidFor(cmd) {
		return errors.New("invalid checkpoint damage fence receipt")
	}
	// rv995: the helper's durable fence proves the fenced resume can never
	// run or produce a result, and the CP no longer delivers it, so its
	// result-less resume journal entry would otherwise stay forever and use
	// one of the 16 regular journal slots. It is removed before the CP
	// completion: after a crash between the two, the fence is still pending,
	// is delivered again, and the helper replays its receipt.
	records, e := c.readCheckpoints()
	if e != nil {
		return e
	}
	if e = c.compactCheckpointRecords(records, func(old checkpointState) bool {
		return old.Phase == "resume" && old.CheckpointID == op.CheckpointID && old.Resume != nil && old.Resume.CheckpointResume != nil && old.Resume.CheckpointResume.SHA256() == resume.SHA256() && old.result() == nil
	}); e != nil {
		return e
	}
	var reply struct {
		Fence  machines.CheckpointDamageFenceOperation `json:"fence"`
		Replay bool                                    `json:"replay"`
	}
	if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/damage-fence-complete", v, &reply); e != nil {
		return e
	}
	if reply.Fence.Result == nil || !sameCheckpointJSON(*reply.Fence.Result, v) {
		return errors.New("checkpoint damage fence completion")
	}
	return nil
}
