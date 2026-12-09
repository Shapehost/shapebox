package hostruntime

import (
	"bytes"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"time"
)

type CheckpointPin struct {
	CheckpointID   string `json:"checkpoint_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
}
type CheckpointCleanupCommand struct {
	ResumeDisposals      []checkpoint.ResumeRetirementDisposalReference `json:"resume_disposals,omitempty"`
	ContainedRecovery    *CheckpointColdContainedRecoveryResult         `json:"contained_recovery,omitempty"`
	LaunchRecovery       *CheckpointColdLaunchRecoveryResult            `json:"launch_recovery,omitempty"`
	Disposal             *CheckpointColdDisposalResult                  `json:"disposal,omitempty"`
	Cold                 *CheckpointColdRecoveryResult                  `json:"cold,omitempty"`
	Abort                *CheckpointAbortResult                         `json:"abort,omitempty"`
	NodeGenerationSHA256 string                                         `json:"node_generation_sha256"`
	Version              int                                            `json:"version"`
	OperationID          string                                         `json:"operation_id"`
	MachineID            string                                         `json:"machine_id"`
	NodeID               string                                         `json:"node_id"`
	StartOperationID     string                                         `json:"start_operation_id"`
	StartCommandSHA256   string                                         `json:"start_command_sha256"`
	DiskOwnerOperationID string                                         `json:"disk_owner_operation_id"`
	ProfileSHA256        string                                         `json:"profile_sha256"`
	Checkpoints          []CheckpointPin                                `json:"checkpoints"`
}

func (c CheckpointCleanupCommand) Valid() bool {
	if c.Version == 2 {
		if len(c.ResumeDisposals) == 0 || len(c.ResumeDisposals) > checkpoint.MaxRetiredResumeAttempts*1024 {
			return false
		}
		seen := map[string]bool{}
		for _, ref := range c.ResumeDisposals {
			if !ref.Valid() || seen[ref.OperationID] || ref.OperationID == c.OperationID || ref.OperationID == c.StartOperationID || ref.OperationID == c.DiskOwnerOperationID {
				return false
			}
			seen[ref.OperationID] = true
		}
		legacy := c
		legacy.Version = 1
		legacy.ResumeDisposals = nil
		return legacy.Valid()
	}
	if len(c.ResumeDisposals) != 0 {
		return false
	}
	if c.Version != 1 || !digestPattern.MatchString(c.NodeGenerationSHA256) || !operationPattern.MatchString(c.OperationID) || !operationPattern.MatchString(c.MachineID) || !operationPattern.MatchString(c.StartOperationID) || !operationPattern.MatchString(c.DiskOwnerOperationID) || c.OperationID == c.StartOperationID || c.OperationID == c.DiskOwnerOperationID || !digestPattern.MatchString(c.StartCommandSHA256) || !digestPattern.MatchString(c.ProfileSHA256) || len(c.NodeID) == 0 || len(c.NodeID) > 128 || len(c.Checkpoints) < 1 || len(c.Checkpoints) > 1024 {
		return false
	}
	for i, p := range c.Checkpoints {
		if !operationPattern.MatchString(p.CheckpointID) || !digestPattern.MatchString(p.ManifestSHA256) || (i > 0 && c.Checkpoints[i-1].CheckpointID >= p.CheckpointID) {
			return false
		}
	}
	if c.Abort != nil {
		a := c.Abort
		if !a.ValidFor(a.Command) {
			return false
		}
		r := a.Command.Resume
		s := r.Manifest.Source
		if c.OperationID == a.Command.OperationID || c.OperationID == r.Identity.OperationID || c.MachineID != s.MachineID || c.NodeID != s.NodeID || (c.Cold == nil && c.Disposal == nil && c.LaunchRecovery == nil && c.ContainedRecovery == nil && c.NodeGenerationSHA256 != r.Identity.NodeGenerationSHA256) || c.StartOperationID != s.StartOperationID || c.StartCommandSHA256 != s.StartCommandSHA256 || c.DiskOwnerOperationID != s.DiskOwnerOperationID || c.ProfileSHA256 != s.ProfileSHA256 {
			return false
		}
		found := false
		for _, p := range c.Checkpoints {
			if p.CheckpointID == r.Manifest.CheckpointID && p.ManifestSHA256 == r.ManifestSHA256 {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if c.Cold != nil {
		cold := c.Cold
		if c.Abort == nil || !cold.ValidFor(cold.Command) || snapshotHash(cold.Command.Abort) != snapshotHash(*c.Abort) || c.OperationID == cold.Command.Identity.OperationID || c.NodeGenerationSHA256 != cold.Command.Identity.NodeGenerationSHA256 {
			return false
		}
	}
	if c.Disposal != nil {
		d := c.Disposal
		if c.Cold != nil || c.Abort == nil || !d.ValidFor(d.Command) || snapshotHash(d.Command.Cold.Abort) != snapshotHash(*c.Abort) || c.OperationID == d.Command.OperationID || c.OperationID == d.Command.Cold.Identity.OperationID || c.NodeGenerationSHA256 != d.Command.Cold.Identity.NodeGenerationSHA256 {
			return false
		}
	}
	if c.LaunchRecovery != nil {
		r := c.LaunchRecovery
		if c.Cold != nil || c.Disposal != nil || c.Abort == nil || !r.ValidFor(r.Command) || snapshotHash(r.Command.Cold.Abort) != snapshotHash(*c.Abort) || c.OperationID == r.Command.OperationID || c.OperationID == r.Command.Cold.Identity.OperationID || c.NodeGenerationSHA256 != r.Command.Cold.Identity.NodeGenerationSHA256 {
			return false
		}
	}
	if c.ContainedRecovery != nil {
		r := c.ContainedRecovery
		if c.Cold != nil || c.Disposal != nil || c.LaunchRecovery != nil || c.Abort == nil || !r.ValidFor(r.Command) || snapshotHash(r.Command.Cold.Abort) != snapshotHash(*c.Abort) || c.OperationID == r.Command.OperationID || c.OperationID == r.Command.Cold.Identity.OperationID || c.NodeGenerationSHA256 != r.Command.Cold.Identity.NodeGenerationSHA256 {
			return false
		}
	}
	return true
}
func (c CheckpointCleanupCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return snapshotHash(c)
}

type CheckpointCleanupResult struct {
	Version          int                      `json:"version"`
	Command          CheckpointCleanupCommand `json:"command"`
	Deleted          DeleteReceipt            `json:"deleted"`
	CompletedAt      time.Time                `json:"completed_at"`
	ArtifactsRemoved bool                     `json:"artifacts_removed"`
}

func (r CheckpointCleanupResult) ValidFor(c CheckpointCleanupCommand) bool {
	a, _ := json.Marshal(r.Command)
	b, _ := json.Marshal(c)
	return c.Valid() && r.Version == 1 && bytes.Equal(a, b) && r.Deleted.Valid() && r.Deleted.OriginalOperationID == c.StartOperationID && r.Deleted.CommandSHA256 == c.StartCommandSHA256 && r.Deleted.DeleteOperationID == c.OperationID && r.Deleted.ProfileSHA256 == c.ProfileSHA256 && r.ArtifactsRemoved && checkpointTime(r.Deleted.DeletedAt) && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(r.Deleted.DeletedAt)
}
