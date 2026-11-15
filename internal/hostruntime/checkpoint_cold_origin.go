package hostruntime

// CheckpointColdOrigin pins existing protected receipts. It is not itself proof
// of collection: the helper resolves and validates both receipts independently.
type CheckpointColdOrigin struct {
	Version                    int    `json:"version"`
	ColdOperationID            string `json:"cold_operation_id"`
	ColdCommandSHA256          string `json:"cold_command_sha256"`
	ColdMachineCommandSHA256   string `json:"cold_machine_command_sha256"`
	ColdResultSHA256           string `json:"cold_result_sha256"`
	ColdGeneration             int64  `json:"cold_generation"`
	TargetProfileSHA256        string `json:"target_profile_sha256"`
	SourceDiskOwnerOperationID string `json:"source_disk_owner_operation_id"`
	SourceCleanupOperationID   string `json:"source_cleanup_operation_id"`
	SourceCleanupSHA256        string `json:"source_cleanup_sha256"`
}

func (a CheckpointColdOrigin) Valid() bool {
	return a.Version == 1 && operationPattern.MatchString(a.ColdOperationID) && operationPattern.MatchString(a.SourceDiskOwnerOperationID) && operationPattern.MatchString(a.SourceCleanupOperationID) && a.ColdOperationID != a.SourceDiskOwnerOperationID && a.ColdOperationID != a.SourceCleanupOperationID && a.SourceCleanupOperationID != a.SourceDiskOwnerOperationID && a.ColdGeneration >= 3 && a.ColdGeneration <= 1024 && digestPattern.MatchString(a.ColdCommandSHA256) && digestPattern.MatchString(a.ColdMachineCommandSHA256) && digestPattern.MatchString(a.ColdResultSHA256) && digestPattern.MatchString(a.TargetProfileSHA256) && digestPattern.MatchString(a.SourceCleanupSHA256)
}
func (a CheckpointColdOrigin) SHA256() string {
	if !a.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-cold-origin/v1", a)
}
func (a CheckpointColdOrigin) ValidFor(c CheckpointColdRecoveryResult, r CheckpointCleanupResult) bool {
	if !a.Valid() || !c.ValidFor(c.Command) || !r.ValidFor(r.Command) || r.Command.Cold == nil || r.Command.Abort == nil || r.Command.Disposal != nil || r.Command.LaunchRecovery != nil || snapshotHash(*r.Command.Cold) != snapshotHash(c) || snapshotHash(*r.Command.Abort) != snapshotHash(c.Command.Abort) || r.CompletedAt.Before(c.CompletedAt) {
		return false
	}
	return a.ColdOperationID == c.Command.Identity.OperationID && a.ColdCommandSHA256 == c.Command.SHA256() && a.ColdMachineCommandSHA256 == c.Command.MachineCommandSHA256 && a.ColdResultSHA256 == snapshotHash(c) && a.ColdGeneration == c.Command.Identity.MachineGeneration && a.TargetProfileSHA256 == c.Status.ProfileSHA256 && a.SourceDiskOwnerOperationID == c.Command.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID && a.SourceCleanupOperationID == r.Command.OperationID && a.SourceCleanupSHA256 == snapshotHash(r)
}
