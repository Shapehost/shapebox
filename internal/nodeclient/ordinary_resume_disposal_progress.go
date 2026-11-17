package nodeclient

import (
	"context"
	"encoding/hex"
	"errors"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// This report distinguishes an issued CP capability from a protected helper
// execution record. Neither proves process absence or authorizes cleanup.
type OrdinaryDisposalProgressReport struct {
	Version                       int                                        `json:"version"`
	OperationID                   string                                     `json:"operation_id"`
	CommandSHA256                 string                                     `json:"command_sha256"`
	Helper                        hostruntime.OrdinaryResumeDisposalProgress `json:"helper"`
	LastIssuedExecutionSHA256     string                                     `json:"last_issued_execution_sha256,omitempty"`
	SuggestedPriorExecutionSHA256 string                                     `json:"suggested_prior_execution_sha256,omitempty"`
}

func (c *Client) InspectOrdinaryResumeDisposal(ctx context.Context, operation, hash string) (OrdinaryDisposalProgressReport, error) {
	var out OrdinaryDisposalProgressReport
	valid := func(value string, n int) bool {
		raw, e := hex.DecodeString(value)
		return e == nil && len(raw) == n && hex.EncodeToString(raw) == value
	}
	if !valid(operation, 16) || !valid(hash, 32) {
		return out, errors.New("exact disposal selection required")
	}
	c.checkpointMu.Lock()
	defer c.checkpointMu.Unlock()
	c.mu.Lock()
	open, node := c.lock != nil, c.state.NodeID
	runtime, socket := c.checkpointRuntime, c.cfg.HelperSocket
	identityErr := c.validateIssued(issuedIdentity{NodeID: node, CertificatePEM: string(c.state.CertificatePEM), CAPEM: string(c.nodeCA)}, c.state.KeyPEM)
	c.mu.Unlock()
	if !open || len(node) != 32 || identityErr != nil || socket == "" || runtime.OrdinaryResumeDisposalInspect == nil {
		return out, errors.New("installed inspection identity required")
	}
	var response struct {
		Disposal struct {
			CheckpointID              string                                    `json:"checkpoint_id"`
			CopyDiskMiB               int64                                     `json:"copy_disk_mib"`
			Result                    *hostruntime.OrdinaryResumeDisposalResult `json:"result,omitempty"`
			Command                   hostruntime.OrdinaryResumeDisposalCommand `json:"command"`
			LastIssuedExecutionSHA256 string                                    `json:"last_issued_execution_sha256"`
		} `json:"disposal"`
	}
	if err := c.checkpointPost(ctx, "/v1/nodes/checkpoints/ordinary-resume-disposal-next", map[string]string{"operation_id": operation, "command_sha256": hash}, &response); err != nil {
		return out, err
	}
	q := response.Disposal.Command
	if !q.Valid() || q.OperationID != operation || q.SHA256() != hash || q.Recovery.Command.Resume.Manifest.Source.NodeID != node {
		return out, errors.New("inspection selection changed")
	}
	progress, err := runtime.OrdinaryResumeDisposalInspect(ctx, socket, q)
	if err != nil {
		return out, err
	}
	if !progress.ValidFor(q) {
		return out, errors.New("invalid protected inspection")
	}
	issued := response.Disposal.LastIssuedExecutionSHA256
	if issued != "" && !valid(issued, 32) {
		return out, errors.New("invalid issued execution identity")
	}
	out = OrdinaryDisposalProgressReport{Version: 1, OperationID: operation, CommandSHA256: hash, Helper: progress, LastIssuedExecutionSHA256: issued, SuggestedPriorExecutionSHA256: issued}
	if progress.ExecutionPresent {
		out.SuggestedPriorExecutionSHA256 = progress.LastExecutionSHA256
	}
	return out, nil
}
