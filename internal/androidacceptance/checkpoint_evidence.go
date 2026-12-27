package androidacceptance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// Only retain the digest of the validated receipt identity in the public report.
func runtimeDigest(runtime checkpoint.RuntimeIdentity) string {
	raw, err := json.Marshal(runtime)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// A state label alone does not bind an observation to this run. Check both the
// outer row and the identities in the runtime receipts.
func (d *Driver) ownsCheckpoint(cp machines.CheckpointOperation, id string) bool {
	return id != "" && cp.ID == id && cp.ProjectID == d.Config.Project && cp.MachineID == d.source.ID && cp.NodeID == d.source.NodeID
}

func (d *Driver) suspendedCheckpoint(admitted, cp machines.CheckpointOperation, m machines.Machine) bool {
	if !d.ownsCheckpoint(admitted, cp.ID) || !d.ownsCheckpoint(cp, cp.ID) || cp.SuspendCommand == nil || cp.SuspendReceipt == nil || !cp.SuspendReceipt.ValidFor(*cp.SuspendCommand) {
		return false
	}
	source := cp.SuspendCommand.Source
	return admitted.Discovery.Valid() && admitted.Discovery.CheckpointID == cp.ID && admitted.Discovery.Source == source && cp.SuspendCommand.CheckpointID == cp.ID &&
		source.ProjectID == cp.ProjectID && source.MachineID == cp.MachineID && source.NodeID == cp.NodeID && source.GuestBootID == d.binding.GuestBootID &&
		source.DiskOwnerOperationID == d.sourceAdmission.OperationID && m.OperationID == source.DiskOwnerOperationID &&
		source.AssignmentEpoch == d.source.AssignmentEpoch && source.NodeGenerationSHA256 == d.source.NodeGenerationSHA256 &&
		m.AssignmentEpoch == source.AssignmentEpoch && m.NodeGenerationSHA256 == source.NodeGenerationSHA256 &&
		source.StartOperationID == d.source.CurrentOperationID && source.Generation == d.source.Generation && source.AssignmentID == d.source.AssignmentID &&
		m.ID == cp.MachineID && m.ProjectID == cp.ProjectID && m.NodeID == cp.NodeID && m.CurrentOperationID == source.StartOperationID && m.Generation == source.Generation && m.AssignmentID == source.AssignmentID && m.DesiredState == "suspended"
}

// The v5 hash binds the nested resume to the entire machine command
// preimage. Check both versions before accepting an equal digest.
func sameResumeCommand(admitted, current *machines.Command) bool {
	if admitted == nil || current == nil || admitted.Version != 5 || current.Version != 5 ||
		admitted.CheckpointResume == nil || current.CheckpointResume == nil {
		return false
	}
	digest := admitted.SHA256()
	return digest != "" && current.SHA256() == digest
}

func (d *Driver) resumedCheckpoint(admitted, cp machines.CheckpointOperation, m machines.Machine) bool {
	id := d.checkpoint.CheckpointID
	cmd := cp.ResumeCommand
	if !d.ownsCheckpoint(admitted, id) || !d.ownsCheckpoint(cp, id) ||
		!sameResumeCommand(admitted.ResumeCommand, cmd) || cp.ResumeReceipt == nil {
		return false
	}
	r := cmd.CheckpointResume
	return cmd.MachineID == cp.MachineID && cmd.NodeID == cp.NodeID &&
		cmd.DiskOwnerOperationID == d.sourceAdmission.OperationID && m.OperationID == cmd.DiskOwnerOperationID &&
		r.Manifest.CheckpointID == id && r.ManifestSHA256 == d.checkpoint.ManifestSHA256 && cp.ResumeReceipt.ValidFor(*r) &&
		m.ID == cp.MachineID && m.ProjectID == cp.ProjectID && m.NodeID == cp.NodeID && m.DesiredState == "running" &&
		m.CurrentOperationID == cmd.OperationID && m.Generation == cmd.Generation && m.AssignmentID == cmd.AssignmentID &&
		m.AssignmentEpoch == cmd.Epoch && m.NodeGenerationSHA256 == cmd.NodeGeneration
}

func (d *Driver) collectedCheckpoint(admitted, cp machines.CheckpointOperation, previous hostruntime.CheckpointPin) bool {
	c := cp.CollectCommand
	return d.ownsCheckpoint(admitted, previous.CheckpointID) && d.ownsCheckpoint(cp, previous.CheckpointID) && admitted.CollectCommand != nil && c != nil &&
		c.SHA256() == admitted.CollectCommand.SHA256() && c.MachineID == cp.MachineID && c.NodeID == cp.NodeID &&
		c.Target.Manifest.CheckpointID == previous.CheckpointID && c.Target.Manifest.SHA256() == previous.ManifestSHA256 &&
		c.Successor.Manifest.CheckpointID == d.checkpoint.CheckpointID && c.Successor.Manifest.SHA256() == d.checkpoint.ManifestSHA256 &&
		cp.CollectReceipt != nil && cp.CollectReceipt.ValidFor(*c)
}

func (d *Driver) cleanedCheckpoint(cp machines.CheckpointOperation, operation string) bool {
	c := cp.CleanupCommand
	if !d.ownsCheckpoint(cp, d.checkpoint.CheckpointID) || cp.State != "retired" || c == nil || c.OperationID != operation ||
		c.MachineID != cp.MachineID || c.NodeID != cp.NodeID || c.DiskOwnerOperationID != d.sourceAdmission.OperationID ||
		cp.CleanupReceipt == nil || !cp.CleanupReceipt.ValidFor(*c) ||
		cp.SuspendReceipt == nil || cp.SuspendCommand == nil || !cp.SuspendReceipt.ValidFor(*cp.SuspendCommand) ||
		cp.SuspendReceipt.Manifest.SHA256() != d.checkpoint.ManifestSHA256 {
		return false
	}
	// Machine cleanup includes prior suspensions even after collection.
	// Compare independent pins in command order, including a predecessor
	// left uncollected when a resume check stopped the run.
	want := append(slices.Clone(d.earlierCheckpoints), d.checkpoint)
	slices.SortFunc(want, func(a, b hostruntime.CheckpointPin) int { return strings.Compare(a.CheckpointID, b.CheckpointID) })
	return slices.Equal(c.Checkpoints, want)
}
