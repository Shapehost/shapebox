package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"time"
)

func (c *Client) reconcileColdCheckpoint(ctx context.Context) error {
	c.mu.Lock()
	enabled := c.checkpointRuntime.Cold != nil && c.checkpointRuntime.ColdLookup != nil
	node := c.state.NodeID
	c.mu.Unlock()
	if !enabled {
		return nil
	}
	var next struct {
		Cold *machines.CheckpointColdOperation `json:"cold_recovery"`
	}
	if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/cold-next", struct{}{}, &next); e != nil {
		return e
	}
	if next.Cold == nil {
		return nil
	}
	r := next.Cold
	if r.NodeID != node || r.Command.NodeID != node || r.Command.Version != 6 || !r.Command.Valid() || r.Command.OperationID != r.OperationID || r.Command.MachineID != r.MachineID || r.CheckpointID != r.Command.CheckpointColdRecovery.Abort.Command.Resume.Manifest.CheckpointID {
		return errors.New("invalid cold checkpoint delivery")
	}
	s := checkpointState{Version: 1, Phase: "cold", CheckpointID: r.CheckpointID, SHA256: r.Command.SHA256(), Cold: &r.Command}
	if r.DisposalCommand != nil {
		s.Phase = "cold-disposal"
		s.ColdDisposal = r.DisposalCommand
		s.SHA256 = r.DisposalCommand.SHA256()
		if !s.valid() {
			return errors.New("invalid cold disposal delivery")
		}
	}
	if r.LaunchRecoveryCommand != nil {
		s.Phase = "cold-launch-recovery"
		s.ColdDisposal = nil
		s.ColdLaunchRecovery = r.LaunchRecoveryCommand
		s.PriorDisposal = r.DisposalCommand
		s.SHA256 = r.LaunchRecoveryCommand.SHA256()
		if !s.valid() {
			return errors.New("invalid cold launch recovery delivery")
		}
	}
	if r.ContainedRecoveryCommand != nil && r.LaunchRecoveryCommand == nil {
		s.Phase = "cold-contained-recovery"
		s.ColdDisposal = nil
		s.ColdContainedRecovery = r.ContainedRecoveryCommand
		s.PriorDisposal = r.DisposalCommand
		s.SHA256 = r.ContainedRecoveryCommand.SHA256()
		if !s.valid() {
			return errors.New("invalid cold launch recovery delivery")
		}
	}
	records, e := c.readCheckpoints()
	if e != nil {
		return e
	}
	if old, ok := records[s.key()]; ok {
		if !sameCheckpointJSON(old.Cold, s.Cold) {
			return errors.New("cold command changed")
		}
		return c.flushCheckpoint(ctx, old)
	}
	if e = c.saveCheckpoint(s); e != nil {
		return e
	}
	return c.flushCheckpoint(ctx, s)
}
func (c *Client) flushColdCheckpoint(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid cold checkpoint journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	r, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	if socket == "" || r.Cold == nil || r.ColdLookup == nil || node != s.Cold.NodeID {
		return errors.New("cold checkpoint helper unavailable")
	}
	q := *s.Cold.CheckpointColdRecovery
	if s.ColdResult == nil {
		v, found, e := r.ColdLookup(ctx, socket, q)
		if e != nil {
			return e
		}
		if found {
			s.Intent = true
			s.ColdResult = &v
			if e = c.saveCheckpoint(s); e != nil {
				return e
			}
		}
	}
	if s.ColdResult == nil {
		var authority struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/cold-authorize", map[string]string{"operation_id": s.Cold.OperationID, "command_sha256": s.SHA256}, &authority); e != nil {
			return e
		}
		p := authority.Grant.Payload
		now := time.Now()
		if p.Scope != executiongrant.CheckpointColdRecoveryScope || p.CommandSHA256 != s.SHA256 || p.NodeID != node || p.NodeGenerationSHA256 != s.Cold.NodeGeneration || p.OperationID != s.Cold.OperationID || !now.Before(p.ExpiresAt) || p.IssuedAt.After(now.Add(5*time.Second)) || p.ExpiresAt.Sub(p.IssuedAt) > executiongrant.CheckpointMaxLifetime {
			return errors.New("cold checkpoint authority binding")
		}
		if e := c.prepareCheckpointResume(ctx, *s.Cold); e != nil {
			return e
		}
		s.Intent = true
		if e := c.saveCheckpoint(s); e != nil {
			return e
		}
		v, e := r.Cold(ctx, socket, q, authority.Grant)
		if e != nil {
			// CKP-18/CKP-100: a refused, late or lost response does not decide
			// the outcome. One lookup in this delivery adopts the durable
			// receipt of exactly this command; without one the execution
			// stays uncertain and nothing more runs in this delivery.
			if v, e = lookupAfterLostResponse(e, func() (hostruntime.CheckpointColdRecoveryResult, bool, error) {
				return r.ColdLookup(ctx, socket, q)
			}, func(v hostruntime.CheckpointColdRecoveryResult) bool { return v.ValidFor(q) }); e != nil {
				return e
			}
		} else if !v.ValidFor(q) {
			return errors.New("invalid cold checkpoint result")
		}
		s.ColdResult = &v
		if e = c.saveCheckpoint(s); e != nil {
			return e
		}
	}
	var ack struct {
		Replayed bool                              `json:"replayed"`
		Cold     *machines.CheckpointColdOperation `json:"cold_recovery"`
	}
	if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/cold-complete", s.ColdResult, &ack); e != nil {
		return e
	}
	if ack.Cold == nil || ack.Cold.OperationID != s.Cold.OperationID || ack.Cold.CheckpointID != s.CheckpointID || !sameCheckpointJSON(ack.Cold.Command, *s.Cold) || !sameCheckpointJSON(ack.Cold.Receipt, s.ColdResult) {
		return errors.New("invalid cold checkpoint completion")
	}
	if e := c.prepareCheckpointResume(ctx, *s.Cold); e != nil {
		return e
	}
	s.Completed = true
	if e := c.saveCheckpoint(s); e != nil {
		return e
	}
	records, e := c.readCheckpoints()
	if e != nil {
		return e
	}
	return c.compactCheckpointRecords(records, func(old checkpointState) bool {
		return (old.Phase == "cold-disposal" || old.Phase == "cold-launch-recovery" || old.Phase == "cold-contained-recovery") && old.Cold != nil && old.Cold.OperationID == s.Cold.OperationID && old.ColdDisposalResult == nil && old.ColdLaunchRecoveryResult == nil && old.ColdContainedRecoveryResult == nil
	})
}
