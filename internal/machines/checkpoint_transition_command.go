package machines

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func (c Command) validCheckpointTransition() bool {
	r := c.CheckpointTransition
	if r == nil || !r.Valid() || r.MachineCommandSHA256 != c.MachineCommandPreimageSHA256() || c.Action != "machine.checkpoint-transition" || c.ColdOrigin != nil || c.CheckpointResume != nil || c.CheckpointColdRecovery != nil || c.PublicationRestore != nil || c.RestoreIdentity != nil || c.RestoreProjectID != "" || c.SnapshotID != "" || c.SnapshotManifestSHA256 != "" {
		return false
	}
	if !commandID.MatchString(c.MachineID) || !commandID.MatchString(c.OperationID) || !commandID.MatchString(c.AssignmentID) || !text(c.NodeID, 128) || !commandHash.MatchString(c.NodeGeneration) || c.Epoch != 1 || c.Generation < 2 || c.Generation > 1024 || !commandID.MatchString(c.PreviousOperationID) || c.PreviousOperationID == c.OperationID || !commandHash.MatchString(c.PreviousCommandSHA256) || !commandID.MatchString(c.DiskOwnerOperationID) {
		return false
	}
	var a hostruntime.RuntimeArtifacts
	if json.Unmarshal(c.Artifacts, &a) != nil || !a.Valid() || r.Evidence.Target.Qualification.Artifacts == nil || a != *r.Evidence.Target.Qualification.Artifacts {
		return false
	}
	s, i := r.Manifest.Source, r.Identity
	history := r.PriorOwnership.RetiredAttempts
	prior := history[len(history)-1].Resume
	shape := c.Template.EffectiveRuntimeProfile()
	return c.Template.ValidRuntimeProfile() && text(c.Template.Name, 128) && text(c.Template.Pool, 128) && text(c.Template.ArtifactPolicyID, 128) && c.Template.ArtifactPolicyID == r.TargetArtifactPolicyID && c.Template.EffectiveNetworkMode() == s.NetworkMode && shape == r.Manifest.Resources && c.Template.VCPUs == shape.VCPUs && c.Template.MemoryMiB == shape.MemoryMiB && c.Template.DiskMiB == shape.DiskMiB && c.ReservedVCPUs == shape.VCPUs && c.ReservedMemoryMiB == shape.MemoryMiB+shape.OverheadMiB && c.ReservedDiskMiB == shape.DiskBudgetMiB() && c.MachineID == s.MachineID && c.NodeID == s.NodeID && c.OperationID == i.OperationID && c.AssignmentID == i.AssignmentID && c.Epoch == i.AssignmentEpoch && c.Generation == i.MachineGeneration && c.NodeGeneration == i.NodeGenerationSHA256 && c.PreviousOperationID == prior.OperationID && c.PreviousCommandSHA256 == prior.CommandSHA256 && c.DiskOwnerOperationID == s.DiskOwnerOperationID && a.Kernel == s.KernelSHA256 && a.RootFS == s.RootFSSHA256 && a.DataDisk == s.DataDiskSHA256 && a.Initrd == s.InitrdSHA256 && a.Firecracker == s.FirecrackerSHA256 && a.Jailer == s.JailerSHA256
}
