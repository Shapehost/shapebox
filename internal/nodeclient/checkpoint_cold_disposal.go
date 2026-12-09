package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"time"
)

func (c *Client) flushColdDisposalCheckpoint(ctx context.Context, s checkpointState) error {
	if !s.valid() {
		return errors.New("invalid cold disposal journal")
	}
	if s.Completed {
		return nil
	}
	c.mu.Lock()
	r, socket, node := c.checkpointRuntime, c.cfg.HelperSocket, c.state.NodeID
	c.mu.Unlock()
	if socket == "" || r.ColdDisposal == nil || r.ColdDisposalLookup == nil || r.ColdLookup == nil || node != s.Cold.NodeID {
		return errors.New("cold disposal helper unavailable")
	}
	q := *s.ColdDisposal
	if s.ColdDisposalResult == nil {
		v, found, e := r.ColdDisposalLookup(ctx, socket, q)
		if e != nil {
			return e
		}
		if found {
			s.Intent = true
			s.ColdDisposalResult = &v
			if e = c.saveCheckpoint(s); e != nil {
				return e
			}
		}
	}
	if s.ColdDisposalResult == nil {
		// A launch completed before the fence wins, even if its CP reply was lost.
		v, found, e := r.ColdLookup(ctx, socket, q.Cold)
		if e != nil {
			return e
		}
		if found {
			if !v.ValidFor(q.Cold) {
				return errors.New("invalid cold winner")
			}
			winner := checkpointState{Version: 1, Phase: "cold", CheckpointID: s.CheckpointID, SHA256: s.Cold.SHA256(), Cold: s.Cold, ColdResult: &v, Intent: true}
			if e = c.saveCheckpoint(winner); e != nil {
				return e
			}
			if e = c.flushColdCheckpoint(ctx, winner); e != nil {
				return e
			}
			records, e := c.readCheckpoints()
			if e != nil {
				return e
			}
			return c.compactCheckpointRecords(records, func(old checkpointState) bool {
				return old.Phase == "cold-disposal" && old.SHA256 == s.SHA256 && old.ColdDisposalResult == nil
			})
		}
		var authority struct {
			Grant executiongrant.Grant `json:"grant"`
		}
		if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/cold-disposal-authorize", map[string]string{"operation_id": s.Cold.OperationID, "command_sha256": s.SHA256}, &authority); e != nil {
			return e
		}
		p := authority.Grant.Payload
		now := time.Now()
		if p.Scope != executiongrant.CheckpointColdDisposalScope || p.CommandSHA256 != s.SHA256 || p.NodeID != node || p.NodeGenerationSHA256 != s.Cold.NodeGeneration || p.OperationID != q.OperationID || !now.Before(p.ExpiresAt) || p.IssuedAt.After(now.Add(5*time.Second)) || p.ExpiresAt.Sub(p.IssuedAt) > executiongrant.CheckpointMaxLifetime {
			return errors.New("cold disposal authority binding")
		}
		s.Intent = true
		if e := c.saveCheckpoint(s); e != nil {
			return e
		}
		disposed, e := r.ColdDisposal(ctx, socket, q, authority.Grant)
		if e != nil {
			// CKP-18/CKP-100: a refused, late or lost response does not decide
			// the outcome. One lookup in this delivery adopts the durable
			// receipt of exactly this command; without one the execution
			// stays uncertain and nothing more runs in this delivery.
			if disposed, e = lookupAfterLostResponse(e, func() (hostruntime.CheckpointColdDisposalResult, bool, error) {
				return r.ColdDisposalLookup(ctx, socket, q)
			}, func(v hostruntime.CheckpointColdDisposalResult) bool { return v.ValidFor(q) }); e != nil {
				return e
			}
		} else if !disposed.ValidFor(q) {
			return errors.New("invalid cold disposal result")
		}
		s.ColdDisposalResult = &disposed
		if e = c.saveCheckpoint(s); e != nil {
			return e
		}
	}
	var ack struct {
		Replayed bool                              `json:"replayed"`
		Cold     *machines.CheckpointColdOperation `json:"cold_recovery"`
	}
	if e := c.checkpointPost(ctx, "/v1/nodes/checkpoints/cold-disposal-complete", s.ColdDisposalResult, &ack); e != nil {
		return e
	}
	if ack.Cold == nil || ack.Cold.OperationID != s.Cold.OperationID || ack.Cold.CheckpointID != s.CheckpointID || !sameCheckpointJSON(ack.Cold.Command, *s.Cold) || !sameCheckpointJSON(ack.Cold.DisposalReceipt, s.ColdDisposalResult) {
		return errors.New("invalid cold disposal completion")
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
		return (old.Phase == "cold" || old.Phase == "cold-launch-recovery" || old.Phase == "cold-contained-recovery") && old.Cold != nil && old.Cold.OperationID == s.Cold.OperationID && old.ColdResult == nil && old.ColdLaunchRecoveryResult == nil && old.ColdContainedRecoveryResult == nil
	})
}
