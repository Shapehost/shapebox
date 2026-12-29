package hostruntime

// CleanupDamageTarget identifies an unclaimed suspended checkpoint in a
// pending tenant delete. It conveys no cleanup or recovery authority.
type CleanupDamageTarget struct {
	Cleanup   CheckpointCleanupCommand
	Suspended SuspendResult
}

func (t CleanupDamageTarget) Valid() bool {
	c, r := t.Cleanup, t.Suspended
	if c.Version != 1 || c.StartOperationID != c.DiskOwnerOperationID || len(c.Checkpoints) != 1 || c.Abort != nil || c.Cold != nil || c.Disposal != nil || c.LaunchRecovery != nil || c.ContainedRecovery != nil || !c.Valid() || !r.ValidFor(r.Command) {
		return false
	}
	m := r.Manifest
	s := m.Source
	return c.Checkpoints[0].CheckpointID == m.CheckpointID && c.Checkpoints[0].ManifestSHA256 == m.SHA256() &&
		c.OperationID != s.SuspendOperationID && c.NodeID == s.NodeID && c.MachineID == s.MachineID && c.NodeGenerationSHA256 == s.NodeGenerationSHA256 &&
		c.ProfileSHA256 == s.ProfileSHA256 && c.DiskOwnerOperationID == s.DiskOwnerOperationID && c.StartOperationID == s.StartOperationID && c.StartCommandSHA256 == s.StartCommandSHA256
}
