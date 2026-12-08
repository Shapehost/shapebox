package machines

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func (c Command) validCheckpointColdRecovery() bool {
	r := c.CheckpointColdRecovery
	if r == nil || !r.Valid() || c.CheckpointResume != nil || c.Action != "machine.checkpoint.cold-recover" || r.MachineCommandSHA256 != c.MachineCommandPreimageSHA256() {
		return false
	}
	// Validate the unchanged template/artifact/shape envelope without granting
	// generic start authority to this dedicated execution command.
	base := c
	base.Version, base.Action, base.CheckpointColdRecovery = 2, "machine.start", nil
	if !base.Valid() {
		return false
	}
	m := r.Abort.Command.Resume.Manifest
	s, i := m.Source, r.Identity
	var a hostruntime.RuntimeArtifacts
	if json.Unmarshal(c.Artifacts, &a) != nil {
		return false
	}
	return c.MachineID == s.MachineID && c.NodeID == s.NodeID && c.OperationID == i.OperationID && c.AssignmentID == i.AssignmentID && c.Epoch == i.AssignmentEpoch && c.Generation == i.MachineGeneration && c.NodeGeneration == i.NodeGenerationSHA256 && c.PreviousOperationID == r.Abort.Command.Resume.Identity.OperationID && c.PreviousCommandSHA256 == r.Abort.Command.Resume.SHA256() && c.DiskOwnerOperationID == c.OperationID && c.Template.ArtifactPolicyID == s.ArtifactPolicyID && c.Template.EffectiveNetworkMode() == s.NetworkMode && c.Template.EffectiveRuntimeProfile() == m.Resources && a.Kernel == s.KernelSHA256 && a.RootFS == s.RootFSSHA256 && a.DataDisk == s.DataDiskSHA256 && a.Initrd == s.InitrdSHA256 && a.Firecracker == s.FirecrackerSHA256 && a.Jailer == s.JailerSHA256
}
