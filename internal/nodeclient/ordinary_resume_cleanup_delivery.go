package nodeclient

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// DeliverOrdinaryResumeCleanup delivers only the explicit admitted operation.
// It never enrolls, polls ordinary work, retries a resume or compacts evidence.
func (c *Client) DeliverOrdinaryResumeCleanup(ctx context.Context, operation, hash string) error {
	return c.deliverOrdinaryResumeCleanup(ctx, operation, hash, "")
}
func (c *Client) DeliverOrdinaryResumeCleanupRepair(ctx context.Context, operation, hash, repairID string) error {
	if repairID == "" {
		return errors.New("explicit repair operation required")
	}
	return c.deliverOrdinaryResumeCleanup(ctx, operation, hash, repairID)
}
func (c *Client) deliverOrdinaryResumeCleanup(ctx context.Context, operation, hash, repairID string) error {
	const phase = "ordinary-resume-cleanup"
	validHex := func(s string, n int) bool {
		b, e := hex.DecodeString(s)
		return e == nil && len(b) == n && hex.EncodeToString(b) == s
	}
	if !validHex(operation, 16) || !validHex(hash, 32) || (repairID != "" && !validHex(repairID, 16)) {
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
	if matched != nil {
		if err := c.selectOrdinaryCleanupRepair(ctx, matched, repairID); err != nil {
			return err
		}
		return c.flushOrdinaryResumeCleanup(ctx, *matched)
	}
	var next struct {
		Recovery *struct {
			LastIssuedExecutionSHA256 string                                   `json:"last_issued_execution_sha256,omitempty"`
			Amounts                   hostruntime.OrdinaryResumeCleanupAmounts `json:"amounts"`
			CheckpointID              string                                   `json:"checkpoint_id"`
			Command                   hostruntime.OrdinaryResumeCleanupCommand `json:"command"`
			Result                    *hostruntime.OrdinaryResumeCleanupResult `json:"result,omitempty"`
		} `json:"cleanup"`
	}
	if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-cleanup-next", map[string]string{"operation_id": operation, "command_sha256": hash}, &next); e != nil {
		return e
	}
	if next.Recovery == nil {
		return errors.New("requested ordinary cleanup is not pending")
	}
	r := next.Recovery
	q := r.Command
	s := checkpointState{Version: 1, Phase: phase, CheckpointID: r.CheckpointID, SHA256: q.SHA256(), OrdinaryResumeCleanup: &ordinaryResumeCleanupState{Command: q}}
	if r.Result != nil {
		s.OrdinaryResumeCleanup.RemoteResultSHA256 = r.Result.SHA256()
	}
	// Even if CP already has a result, independently recover it from the
	// protected helper or the local durable journal before acknowledgement.
	if r.Result != nil && !r.Result.ValidFor(q) {
		return errors.New("invalid ordinary cleanup response receipt")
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
	if err := c.selectOrdinaryCleanupRepair(ctx, &s, repairID); err != nil {
		return err
	}
	return c.flushOrdinaryResumeCleanup(ctx, s)
}

func (c *Client) selectOrdinaryCleanupRepair(ctx context.Context, s *checkpointState, repairID string) error {
	state := s.OrdinaryResumeCleanup
	if state == nil {
		return errors.New("missing cleanup journal")
	}
	if repairID == "" {
		if !state.SelectedRepair.IsZero() {
			return errors.New("explicit disposal repair selection required")
		}
		return nil
	}
	var response struct {
		Repair struct {
			Outcome string                                   `json:"outcome,omitempty"`
			Command hostruntime.OrdinaryResumeCleanupCommand `json:"command"`
			Repair  hostruntime.OrdinaryResumeCleanupRepair  `json:"repair"`
		} `json:"repair"`
	}
	if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-next", map[string]string{"operation_id": repairID, "command_sha256": s.SHA256}, &response); err != nil {
		return err
	}
	next := response.Repair
	if !next.Command.Valid() || next.Command.SHA256() != s.SHA256 || next.Repair.IsZero() || !next.Repair.ValidFor(state.Command) || next.Repair.OperationID != repairID {
		return errors.New("repair selection differs from admitted authority")
	}
	if state.SelectedRepair == next.Repair {
		return nil
	}
	if next.Repair.Generation <= state.SelectedRepair.Generation {
		return errors.New("disposal repair generation regressed")
	}
	if state.Result != nil || s.Completed {
		return nil
	}
	if state.ExecutionIntent {
		e := hostruntime.OrdinaryResumeCleanupExecution{Command: state.Command, Preparation: *state.Preparation}
		if len(state.PriorPreparations) >= 16 {
			return errors.New("disposal intent retention bound")
		}
		state.PriorPreparations = append(state.PriorPreparations, e.Preparation)
	}
	state.SelectedRepair = next.Repair
	state.Request = nil
	state.Preparation = nil
	state.ExecutionIntent = false
	// An issued repair can refer to an undelivered attempt even if the local
	// journal was lost. Its helper independently proves full original inventory.
	if len(state.PriorPreparations) == 0 {
		s.Intent = false
	}
	return c.saveCheckpoint(*s)
}
