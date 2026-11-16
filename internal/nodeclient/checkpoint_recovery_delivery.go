package nodeclient

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/ccycv/agents-cloud/internal/machines"
)

// DeliverHistoricalCheckpoint delivers exactly one administrator-selected
// retirement/disposal. It never calls normal reconciliation or compacts unrelated
// journals. Existing durable results take precedence over polling new work.
func (c *Client) DeliverHistoricalCheckpoint(ctx context.Context, phase, operation, hash string) error {
	validHex := func(s string, n int) bool {
		b, e := hex.DecodeString(s)
		return e == nil && len(b) == n && hex.EncodeToString(b) == s
	}
	if (phase != "resume-retirement" && phase != "resume-disposal") || !validHex(operation, 16) || !validHex(hash, 32) {
		return errors.New("exact historical recovery phase, operation and command hash required")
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
				return errors.New("historical recovery identity conflict")
			}
			copy := s
			matched = &copy
		}
	}
	flush := func(s checkpointState) error {
		if s.Phase == "resume-retirement" {
			return c.flushResumeRetirement(ctx, s)
		}
		return c.flushResumeDisposal(ctx, s)
	}
	if matched != nil {
		return flush(*matched)
	}
	var s checkpointState
	if phase == "resume-retirement" {
		var next struct {
			Checkpoint *machines.CheckpointOperation `json:"checkpoint"`
		}
		if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/next", struct{}{}, &next); e != nil {
			return e
		}
		if next.Checkpoint == nil || next.Checkpoint.NodeID != node || next.Checkpoint.State != "resume_retiring" {
			return errors.New("requested retirement is not pending")
		}
		s, e = checkpointAssigned(*next.Checkpoint)
		if e != nil {
			return e
		}
	} else {
		var next struct {
			Disposal *machines.ResumeDisposalOperation `json:"disposal"`
		}
		if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/resume-disposal-next", struct{}{}, &next); e != nil {
			return e
		}
		if next.Disposal == nil {
			return errors.New("requested disposal is not pending")
		}
		r := next.Disposal
		q := r.Command
		if !q.Valid() || r.OperationID != q.OperationID || r.CheckpointID != q.Retirement.Command.Resume.Manifest.CheckpointID || r.RetirementOperationID != q.Retirement.Command.OperationID || r.ResumeOperationID != q.Retirement.Command.Resume.Identity.OperationID || r.Result != nil || r.CopyDiskMiB != q.CopyBudgetMiB() {
			return errors.New("invalid historical disposal delivery")
		}
		s = checkpointState{Version: 1, Phase: phase, CheckpointID: r.CheckpointID, SHA256: q.SHA256(), ResumeDisposal: &resumeDisposalState{Command: q}}
	}
	n, _, op, _ := s.binding()
	if !s.valid() || s.Phase != phase || n != node || op != operation || s.SHA256 != hash {
		return errors.New("pending operation differs from exact recovery selection")
	}
	regular := 0
	for _, record := range records {
		if record.Phase != "cleanup" {
			regular++
		}
	}
	if len(records) >= 2048 || regular >= 16 {
		return errors.New("checkpoint retention bound")
	}
	if e = c.saveCheckpoint(s); e != nil {
		return e
	}
	return flush(s)
}
