package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"time"
)

// TransitionCollectCommand retires one consumed transition checkpoint. It does
// not authorize removing a successor checkpoint or original writable disks.
type TransitionCollectCommand struct {
	Version           int                                            `json:"version"`
	OperationID       string                                         `json:"operation_id"`
	Resume            TransitionResumeResult                         `json:"resume"`
	ExpectedOwnership checkpoint.TransitionOwnership                 `json:"expected_ownership"`
	Successor         SuspendResult                                  `json:"successor"`
	PriorDisposals    []checkpoint.ResumeRetirementDisposalReference `json:"prior_disposals"`
	IssuedAt          time.Time                                      `json:"issued_at"`
}

func (c TransitionCollectCommand) Valid() bool {
	r, o, next := c.Resume, c.ExpectedOwnership, c.Successor
	if c.Version != 1 || !r.ValidFor(r.Command) || !o.ValidFor(r.Command.Manifest) || o.Phase != "transition_exited" || o.Resume != r.Command.ResumeIdentity() || o.Transition != r.Command.Proof || checkpoint.OwnershipSHA256(o.PriorOwnership) != checkpoint.OwnershipSHA256(r.Command.PriorOwnership) || o.Runtime == nil || *o.Runtime != r.Runtime || o.ResumeExit == nil || !next.ValidFor(next.Command) || next.SourceExit != *o.ResumeExit || !transitionOperationDistinct(c.OperationID, r.Command, o) || !checkpoint.ResumeDisposalsValidFor(r.Command.Manifest, o.PriorOwnership, c.PriorDisposals) || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(next.CompletedAt) || !checkpointPrelaunchBounded(c) {
		return false
	}
	for _, d := range c.PriorDisposals {
		if d.OperationID == c.OperationID {
			return false
		}
	}
	old, successor := r.Command.Manifest, next.Manifest
	a, b := old.Source, successor.Source
	if c.OperationID == successor.CheckpointID || c.OperationID == b.SuspendOperationID || successor.CheckpointID == old.CheckpointID || b.StartOperationID != r.Command.Identity.OperationID || b.StartCommandSHA256 != r.Command.SHA256() || b.Generation != r.Command.Identity.MachineGeneration || b.AssignmentID != r.Command.Identity.AssignmentID || b.AssignmentEpoch != r.Command.Identity.AssignmentEpoch || b.NodeGenerationSHA256 != r.Command.Identity.NodeGenerationSHA256 {
		return false
	}
	return !next.SourceExit.ExitedAt.Before(r.CompletedAt) && successor.Resources == old.Resources && successor.Compatibility == r.Command.CurrentCompatibility && b.MachineID == a.MachineID && b.NodeID == a.NodeID && b.DiskOwnerOperationID == a.DiskOwnerOperationID && b.ProfileSHA256 == a.ProfileSHA256 && b.ProjectID == a.ProjectID && b.NetworkMode == a.NetworkMode && b.ArtifactPolicyID == r.Command.TargetArtifactPolicyID && b.RuntimeProfileSHA256 == a.RuntimeProfileSHA256 && b.GuestBootID == a.GuestBootID && b.KernelSHA256 == a.KernelSHA256 && b.RootFSSHA256 == a.RootFSSHA256 && b.DataDiskSHA256 == a.DataDiskSHA256 && b.InitrdSHA256 == a.InitrdSHA256 && b.FirecrackerSHA256 == a.FirecrackerSHA256 && b.JailerSHA256 == a.JailerSHA256
}
func (c TransitionCollectCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return c.digest()
}

// digest is SHA256 for a command the caller has already validated.
func (c TransitionCollectCommand) digest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-collect-command/v1", c)
}

// TransitionCollectResultMaxBytes bounds the full receipt, which repeats the
// ownership lineage alongside its independently 64 KiB-bounded command.
const TransitionCollectResultMaxBytes = TransitionCleanupMaxBytes

type TransitionCollectResult struct {
	Version          int                                    `json:"version"`
	Command          TransitionCollectCommand               `json:"command"`
	Collection       checkpoint.TransitionCollectionReceipt `json:"collection"`
	ArtifactsRemoved bool                                   `json:"artifacts_removed"`
	BackingRemoved   bool                                   `json:"backing_removed"`
	CompletedAt      time.Time                              `json:"completed_at"`
}

func (r TransitionCollectResult) ValidFor(c TransitionCollectCommand) bool {
	if !transitionCleanupBounded(r) || r.Version != 1 || !c.Valid() || r.Command.SHA256() != c.digest() {
		return false
	}
	return r.validForValid(c)
}

// validSelf is ValidFor(r.Command). The embedded command is the bound command,
// so it is validated once; r.Command.SHA256() == c.SHA256() holds trivially.
func (r TransitionCollectResult) validSelf() bool {
	return transitionCleanupBounded(r) && r.Version == 1 && r.Command.Valid() && r.validForValid(r.Command)
}

// validForValid is the remainder of ValidFor for a validated command c that
// r.Command has been bound to by the caller.
func (r TransitionCollectResult) validForValid(c TransitionCollectCommand) bool {
	if !r.Collection.Valid() || r.Collection.Manifest.SHA256() != c.Resume.Command.ManifestSHA256 || !r.ArtifactsRemoved || !r.BackingRemoved || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(r.Collection.CollectedAt) || r.Collection.CollectedAt.Before(c.IssuedAt) {
		return false
	}
	o, want := r.Collection.Ownership, c.ExpectedOwnership
	// Retirement adds only the exact supplied disposal references and phase step.
	want.Phase = "transition_retired"
	want.Revision++
	want.PriorDisposals = c.PriorDisposals
	return o.SHA256() == want.SHA256()
}
func (r TransitionCollectResult) SHA256() string {
	if !r.validSelf() {
		return ""
	}
	return transitionCleanupHash("agents-cloud/checkpoint-transition-collect-result/v1", r)
}
