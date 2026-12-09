package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"time"
)

// CheckpointCollectCommand collects one consumed checkpoint. The successor's
// durable suspend receipt proves the exact consumer exited; it does not grant
// authority over the successor checkpoint, current runtime or original disks.
type CheckpointCollectCommand struct {
	ResumeDisposals      []checkpoint.ResumeRetirementDisposalReference `json:"resume_disposals,omitempty"`
	Version              int                                            `json:"version"`
	OperationID          string                                         `json:"operation_id"`
	NodeGenerationSHA256 string                                         `json:"node_generation_sha256"`
	MachineID            string                                         `json:"machine_id"`
	NodeID               string                                         `json:"node_id"`
	DiskOwnerOperationID string                                         `json:"disk_owner_operation_id"`
	ProfileSHA256        string                                         `json:"profile_sha256"`
	Target               SuspendResult                                  `json:"target"`
	Resume               ResumeResult                                   `json:"resume"`
	Successor            SuspendResult                                  `json:"successor"`
}

func (c CheckpointCollectCommand) Valid() bool {
	if c.Version == 2 {
		owner := c.Resume.Command.RetryOwnership
		if c.Resume.Command.Version != 2 || owner == nil || !checkpoint.ResumeDisposalsValidFor(c.Target.Manifest, *owner, c.ResumeDisposals) {
			return false
		}
		for _, ref := range c.ResumeDisposals {
			if ref.OperationID == c.OperationID {
				return false
			}
		}
		return c.validBase()
	}
	if c.Version != 1 || len(c.ResumeDisposals) != 0 || c.Resume.Command.Version != 1 {
		return false
	}
	return c.validBase()
}
func (c CheckpointCollectCommand) validBase() bool {
	if (c.Version != 1 && c.Version != 2) || !operationPattern.MatchString(c.OperationID) || !digestPattern.MatchString(c.NodeGenerationSHA256) || !c.Target.ValidFor(c.Target.Command) || !c.Resume.ValidFor(c.Resume.Command) || !c.Successor.ValidFor(c.Successor.Command) {
		return false
	}
	t, r, s := c.Target.Manifest, c.Resume, c.Successor.Manifest
	if c.MachineID != t.Source.MachineID || c.NodeID != t.Source.NodeID || c.DiskOwnerOperationID != t.Source.DiskOwnerOperationID || c.ProfileSHA256 != t.Source.ProfileSHA256 || c.NodeGenerationSHA256 != t.Source.NodeGenerationSHA256 {
		return false
	}
	if r.Command.ManifestSHA256 != t.SHA256() || r.Command.ProfileSHA256 != c.ProfileSHA256 || c.Successor.SourceExit.Runtime != r.Runtime || c.Successor.SourceExit.ExitedAt.Before(r.CompletedAt) {
		return false
	}
	if s.CheckpointID == t.CheckpointID || s.Source.MachineID != c.MachineID || s.Source.NodeID != c.NodeID || s.Source.DiskOwnerOperationID != c.DiskOwnerOperationID || s.Source.ProfileSHA256 != c.ProfileSHA256 || s.Source.NodeGenerationSHA256 != c.NodeGenerationSHA256 || s.Source.GuestBootID != t.Source.GuestBootID || s.Compatibility != t.Compatibility || s.Resources != t.Resources {
		return false
	}
	if s.Source.ProjectID != t.Source.ProjectID || s.Source.NetworkMode != t.Source.NetworkMode || s.Source.ArtifactPolicyID != t.Source.ArtifactPolicyID || s.Source.RuntimeProfileSHA256 != t.Source.RuntimeProfileSHA256 || s.Source.KernelSHA256 != t.Source.KernelSHA256 || s.Source.RootFSSHA256 != t.Source.RootFSSHA256 || s.Source.DataDiskSHA256 != t.Source.DataDiskSHA256 || s.Source.InitrdSHA256 != t.Source.InitrdSHA256 || s.Source.FirecrackerSHA256 != t.Source.FirecrackerSHA256 || s.Source.JailerSHA256 != t.Source.JailerSHA256 {
		return false
	}
	if s.Source.StartOperationID != r.Command.Identity.OperationID || s.Source.StartCommandSHA256 != r.Command.SHA256() || s.Source.Generation != r.Command.Identity.MachineGeneration || s.Source.AssignmentID != r.Command.Identity.AssignmentID || s.Source.AssignmentEpoch != r.Command.Identity.AssignmentEpoch {
		return false
	}
	for _, id := range []string{t.CheckpointID, s.CheckpointID, t.Source.StartOperationID, t.Source.SuspendOperationID, s.Source.StartOperationID, s.Source.SuspendOperationID, c.DiskOwnerOperationID} {
		if c.OperationID == id {
			return false
		}
	}
	return true
}
func (c CheckpointCollectCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return snapshotHash(c)
}

type CheckpointCollectResult struct {
	Version          int                          `json:"version"`
	Command          CheckpointCollectCommand     `json:"command"`
	Collection       checkpoint.CollectionReceipt `json:"collection"`
	CompletedAt      time.Time                    `json:"completed_at"`
	ArtifactsRemoved bool                         `json:"artifacts_removed"`
	BackingRemoved   bool                         `json:"backing_removed"`
}

func (r CheckpointCollectResult) ValidFor(c CheckpointCollectCommand) bool {
	o := r.Collection.Ownership
	return c.Valid() && sameDisposalReferences(r.Collection.ResumeDisposals, c.ResumeDisposals) && r.Version == 1 && r.Command.SHA256() == c.SHA256() && r.Collection.Valid() && r.Collection.Integrity == nil && r.Collection.Manifest.SHA256() == c.Target.Manifest.SHA256() && o.SourceExit != nil && *o.SourceExit == c.Target.SourceExit && o.Resume != nil && *o.Resume == c.Resume.Command.ResumeIdentity() && o.Runtime != nil && *o.Runtime == c.Resume.Runtime && o.ResumeExit != nil && *o.ResumeExit == c.Successor.SourceExit && r.ArtifactsRemoved && r.BackingRemoved && checkpointTime(r.CompletedAt) && !r.Collection.CollectedAt.Before(c.Successor.CompletedAt) && !r.CompletedAt.Before(r.Collection.CollectedAt)
}

func sameDisposalReferences(a, b []checkpoint.ResumeRetirementDisposalReference) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
