package machines

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// MachineCommandPreimageSHA256 binds every outer command field except the nested
// resume command. The nested command includes this hash, avoiding a hash cycle.
func (c Command) MachineCommandPreimageSHA256() string {
	c.CheckpointResume = nil
	c.CheckpointColdRecovery = nil
	c.CheckpointTransition = nil
	return c.canonicalSHA256()
}
func (c Command) validCheckpointResume() bool {
	r := c.CheckpointResume
	if r == nil || !r.Valid() || c.Action != "machine.resume" || r.MachineCommandSHA256 != c.MachineCommandPreimageSHA256() {
		return false
	}
	base := c
	base.Version = 2
	base.Action = "machine.start"
	base.CheckpointResume = nil
	if !base.Valid() {
		return false
	}
	s := r.Manifest.Source
	i := r.Identity
	var a hostruntime.RuntimeArtifacts
	if json.Unmarshal(c.Artifacts, &a) != nil {
		return false
	}
	previousOperation, previousHash := s.StartOperationID, s.StartCommandSHA256
	if r.Version == 2 {
		history := r.RetryOwnership.RetiredAttempts
		previousOperation = history[len(history)-1].Resume.OperationID
		previousHash = history[len(history)-1].Resume.CommandSHA256
	}
	return c.MachineID == s.MachineID && c.NodeID == s.NodeID && c.OperationID == i.OperationID && c.AssignmentID == i.AssignmentID && c.Epoch == i.AssignmentEpoch && c.Generation == i.MachineGeneration && c.NodeGeneration == i.NodeGenerationSHA256 && c.PreviousOperationID == previousOperation && c.PreviousCommandSHA256 == previousHash && c.DiskOwnerOperationID == s.DiskOwnerOperationID && c.Template.ArtifactPolicyID == s.ArtifactPolicyID && c.Template.EffectiveNetworkMode() == s.NetworkMode && c.Template.EffectiveRuntimeProfile() == r.Manifest.Resources && a.Kernel == s.KernelSHA256 && a.RootFS == s.RootFSSHA256 && a.DataDisk == s.DataDiskSHA256 && a.Initrd == s.InitrdSHA256 && a.Firecracker == s.FirecrackerSHA256 && a.Jailer == s.JailerSHA256
}
