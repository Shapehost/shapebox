package hostruntime

import "slices"

// TeardownTerminal describes the canonical records of one completed delete.
// Ordinary stop and delete records do not name a project, machine or node.
// Only a warm resume supplies these fields from its checkpoint manifest.
type TeardownTerminal struct {
	OwnerOperationID, HeadOperationID, StopSHA256, DeleteSHA256 string
	ProjectID, MachineID, NodeID, GenerationSHA256              string
	OrdinaryCommandSHA256                                       string
}

func ordinaryTerminal(owner, head string, stopped PersistentStatus, deleted DeleteReceipt) (TeardownTerminal, error) {
	if !operationPattern.MatchString(owner) || !deleted.Valid() || deleted.OriginalOperationID != head ||
		deleted.DeleteOperationID == owner || deleted.DeleteOperationID == head ||
		!stopped.ValidObservation() || stopped.State != "stopped" || !stopped.StartedSuccessfully() ||
		stopped.OperationID != head || stopped.CommandSHA256 != deleted.CommandSHA256 ||
		stopped.ProfileSHA256 != deleted.ProfileSHA256 || deleted.DeletedAt.Before(*stopped.StoppedAt) {
		return TeardownTerminal{}, ErrRecoveryRequired
	}
	return TeardownTerminal{OwnerOperationID: owner, HeadOperationID: head, OrdinaryCommandSHA256: deleted.CommandSHA256,
		StopSHA256: snapshotHash(stopped), DeleteSHA256: snapshotHash(deleted)}, nil
}

func warmTerminal(owner string, resumed ResumeResult, stopped PersistentStatus, result CheckpointCleanupResult) (TeardownTerminal, error) {
	c, r := result.Command, resumed.Command
	src := r.Manifest.Source
	if c.Version != 1 || c.Abort != nil || !result.ValidFor(c) || r.Version != 1 || !resumed.ValidFor(r) ||
		c.DiskOwnerOperationID != owner || src.DiskOwnerOperationID != owner ||
		c.StartOperationID != resumed.Runtime.OperationID || c.StartCommandSHA256 != resumed.Runtime.CommandSHA256 ||
		c.ProfileSHA256 != src.ProfileSHA256 || c.ProfileSHA256 != r.ProfileSHA256 ||
		c.MachineID != src.MachineID || c.NodeID != src.NodeID || c.NodeGenerationSHA256 != src.NodeGenerationSHA256 ||
		!slices.Contains(c.Checkpoints, CheckpointPin{CheckpointID: r.Manifest.CheckpointID, ManifestSHA256: r.ManifestSHA256}) ||
		!checkpointStoppedMatches(stopped, resumed) || stopped.StoppedAt.Before(resumed.CompletedAt) ||
		result.Deleted.DeletedAt.Before(*stopped.StoppedAt) {
		return TeardownTerminal{}, ErrRecoveryRequired
	}
	return TeardownTerminal{OwnerOperationID: owner, HeadOperationID: c.StartOperationID,
		StopSHA256: snapshotHash(stopped), DeleteSHA256: snapshotHash(result),
		ProjectID: src.ProjectID, MachineID: src.MachineID, NodeID: src.NodeID, GenerationSHA256: src.NodeGenerationSHA256}, nil
}
