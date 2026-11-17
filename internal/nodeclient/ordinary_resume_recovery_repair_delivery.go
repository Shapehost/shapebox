package nodeclient

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// DeliverOrdinaryRecoveryRepair delivers only the explicit admitted operation.
// It never enrolls, polls ordinary work, retries a resume or compacts evidence.
func (c *Client) DeliverOrdinaryRecoveryRepair(ctx context.Context, operation, hash string) error {
	const phase = "ordinary-resume-recovery-repair"
	validHex := func(s string, n int) bool {
		b, e := hex.DecodeString(s)
		return e == nil && len(b) == n && hex.EncodeToString(b) == s
	}
	if !validHex(operation, 16) || !validHex(hash, 32) {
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
		return c.flushOrdinaryRecoveryRepair(ctx, *matched)
	}
	var next struct {
		Recovery *struct {
			CheckpointID string                                          `json:"checkpoint_id"`
			Command      hostruntime.OrdinaryResumeRecoveryRepairCommand `json:"command"`
			Result       *hostruntime.OrdinaryResumeRecoveryRepairResult `json:"result,omitempty"`
			Terminal     *hostruntime.OrdinaryResumeRecoveryResult       `json:"terminal,omitempty"`
		} `json:"repair"`
	}
	if e = c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-next", map[string]string{"repair_id": operation, "command_sha256": hash}, &next); e != nil {
		return e
	}
	if next.Recovery == nil {
		return errors.New("requested ordinary recovery is not pending")
	}
	r := next.Recovery
	q := r.Command
	s := checkpointState{Version: 1, Phase: phase, CheckpointID: r.CheckpointID, SHA256: q.SHA256(), OrdinaryRecoveryRepair: &ordinaryRecoveryRepairState{Command: q, RemoteResult: r.Result, Terminal: r.Terminal}}
	// Even if CP already has a result, independently recover it from the
	// protected helper or the local durable journal before acknowledgement.
	if r.Result != nil && !r.Result.ValidFor(q) {
		return errors.New("invalid ordinary recovery response receipt")
	}
	for _, prior := range records {
		if q.PriorRepairID == "" && prior.OrdinaryResumeRecovery != nil && prior.OrdinaryResumeRecovery.Command.OperationID == q.Command.OperationID && prior.OrdinaryResumeRecovery.ExecutionIntent {
			p := prior.OrdinaryResumeRecovery
			e := hostruntime.OrdinaryResumeRecoveryExecution{Command: p.Command, Preparation: *p.Preparation}
			if e.SHA256() != q.PriorExecutionSHA256 {
				return errors.New("repair differs from retained original execution")
			}
		}
		if q.PriorRepairID != "" && prior.OrdinaryRecoveryRepair != nil && prior.OrdinaryRecoveryRepair.Command.RepairID == q.PriorRepairID && prior.OrdinaryRecoveryRepair.ExecutionIntent {
			p := prior.OrdinaryRecoveryRepair
			e := hostruntime.OrdinaryResumeRecoveryRepairExecution{Repair: p.Command, Preparation: *p.Preparation}
			if e.SHA256() != q.PriorExecutionSHA256 {
				return errors.New("repair differs from retained prior generation")
			}
		}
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
	return c.flushOrdinaryRecoveryRepair(ctx, s)
}
