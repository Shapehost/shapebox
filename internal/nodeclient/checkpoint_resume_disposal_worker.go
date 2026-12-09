package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
)

// Disposal has its own queue: it never replaces the running/retryable checkpoint
// pointer. The common journal mutex serializes it with every checkpoint phase.
func (c *Client) ReconcileResumeDisposals(ctx context.Context) error {
	c.checkpointMu.Lock()
	defer c.checkpointMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	open, node := c.lock != nil, c.state.NodeID
	c.mu.Unlock()
	if !open {
		return errors.New("client closed")
	}
	records, err := c.readCheckpoints()
	if err != nil {
		return err
	}
	if err := c.compactCheckpointRecords(records, func(s checkpointState) bool { return s.Phase == "resume-disposal" && s.Completed }); err != nil {
		return err
	}
	keys := make([]string, 0, len(records))
	for key, s := range records {
		if s.Phase == "resume-disposal" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		return c.flushResumeDisposal(ctx, records[keys[0]])
	}
	var next struct {
		Disposal *machines.ResumeDisposalOperation `json:"disposal"`
	}
	if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/resume-disposal-next", struct{}{}, &next); err != nil {
		return err
	}
	if next.Disposal == nil {
		return nil
	}
	r := next.Disposal
	q := r.Command
	if !q.Valid() || q.Retirement.Command.Resume.Manifest.Source.NodeID != node || r.OperationID != q.OperationID || r.CheckpointID != q.Retirement.Command.Resume.Manifest.CheckpointID || r.RetirementOperationID != q.Retirement.Command.OperationID || r.ResumeOperationID != q.Retirement.Command.Resume.Identity.OperationID || r.Result != nil || r.CopyDiskMiB != q.CopyBudgetMiB() {
		return errors.New("invalid disposal delivery")
	}
	s := checkpointState{Version: 1, Phase: "resume-disposal", CheckpointID: r.CheckpointID, SHA256: q.SHA256(), ResumeDisposal: &resumeDisposalState{Command: q}}
	regular, regularBytes := 0, 0
	for _, record := range records {
		if record.Phase != "cleanup" {
			regular++
			raw, _ := json.Marshal(record)
			regularBytes += len(raw)
		}
	}
	if len(records) >= 2048 || regular >= 16 || regularBytes > (8<<20)-checkpointWireLimit {
		return errors.New("checkpoint retention bound")
	}
	if err := c.saveCheckpoint(s); err != nil {
		return err
	}
	return c.flushResumeDisposal(ctx, s)
}

func (c *Client) RunResumeDisposalWorker(ctx context.Context, onError func()) {
	for ctx.Err() == nil {
		work, cancel := context.WithTimeout(ctx, executiongrant.CheckpointResumeDisposalPrepareMaxLifetime+100*time.Second)
		err := c.ReconcileResumeDisposals(work)
		// CKP-105 S5b: the platform operator's R4 residue disposals share
		// this worker (and its worker_errors label) with the other
		// operator disposals.
		if e := c.ReconcileSuspendResidueDisposals(work); err == nil {
			err = e
		}
		cancel()
		if err != nil && ctx.Err() == nil && onError != nil {
			onError()
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
