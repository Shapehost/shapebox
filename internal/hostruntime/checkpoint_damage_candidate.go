package hostruntime

import (
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// CheckpointDamageCandidate describes a requested same-boot successor.
// This is a read-only eligibility check. It conveys no launch authority,
// reservation, disposal right or permission to write a cold claim.
type CheckpointDamageCandidate struct {
	Version                 int                         `json:"version"`
	Fence                   CheckpointDamageFenceResult `json:"fence"`
	FenceSHA256             string                      `json:"fence_sha256"`
	Source                  string                      `json:"source"`
	Identity                checkpoint.ResumeIdentity   `json:"identity"`
	IssuedAt                time.Time                   `json:"issued_at"`
	ProcessLossAcknowledged bool                        `json:"process_loss_acknowledged"`
	DiskConsistency         string                      `json:"disk_consistency"`
}

func (c CheckpointDamageCandidate) Valid() bool {
	if c.Version != 1 || !c.ProcessLossAcknowledged || c.DiskConsistency != CheckpointColdDiskConsistency ||
		!checkpointTime(c.IssuedAt) || c.IssuedAt.Before(c.Fence.CompletedAt) || c.FenceSHA256 == "" || c.Fence.SHA256() != c.FenceSHA256 {
		return false
	}
	resume := c.Fence.Command.Resume()
	source, ok := checkpoint.DamageRecoverySourceForManifest(c.Fence.Diagnosis, resume.Manifest)
	if !ok || source == "" || source != c.Source {
		return false
	}
	next := c.Identity
	prior := resume.Manifest.Source
	if next.CommandSHA256 != "" || next.PreviousRetirementSHA256 != "" || next.AssignmentEpoch != 1 ||
		next.MachineGeneration != resume.Identity.MachineGeneration+1 || next.MachineGeneration > 1024 ||
		next.NodeGenerationSHA256 != resume.Identity.NodeGenerationSHA256 ||
		!operationPattern.MatchString(next.OperationID) || !operationPattern.MatchString(next.AssignmentID) ||
		next.AssignmentID == resume.Identity.AssignmentID || next.AssignmentID == prior.AssignmentID {
		return false
	}
	for _, old := range []string{resume.Identity.OperationID, c.Fence.Command.OperationID, prior.StartOperationID, prior.SuspendOperationID, prior.DiskOwnerOperationID} {
		if next.OperationID == old {
			return false
		}
	}
	return true
}
