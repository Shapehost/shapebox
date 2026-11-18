package hostruntime

import "time"

// CheckpointColdLaunchRecoveryCommand authorizes collection of an exactly
// recorded dead cold executor, never a replacement launch or graceful stop.
type CheckpointColdLaunchRecoveryCommand struct {
	Version                    int                           `json:"version"`
	OperationID                string                        `json:"operation_id"`
	Cold                       CheckpointColdRecoveryCommand `json:"cold"`
	IssuedAt                   time.Time                     `json:"issued_at"`
	TargetDataLossAcknowledged bool                          `json:"target_data_loss_acknowledged"`
}

func (c CheckpointColdLaunchRecoveryCommand) Valid() bool {
	if c.Version != 1 || !c.TargetDataLossAcknowledged || !c.Cold.Valid() || !operationPattern.MatchString(c.OperationID) || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(c.Cold.IssuedAt) || !checkpointPrelaunchBounded(c) {
		return false
	}
	a := c.Cold.Abort.Command
	s := a.Resume.Manifest.Source
	for _, id := range []string{c.Cold.Identity.OperationID, a.OperationID, a.Resume.Identity.OperationID, s.StartOperationID, s.SuspendOperationID, s.DiskOwnerOperationID} {
		if c.OperationID == id {
			return false
		}
	}
	return true
}
func (c CheckpointColdLaunchRecoveryCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return c.digest()
}
func (c CheckpointColdLaunchRecoveryCommand) FenceSHA256() string {
	if !c.Valid() {
		return ""
	}
	return c.fenceDigest()
}

// digest and fenceDigest are SHA256 and FenceSHA256 for an already validated
// command; c.Valid() covers c.Cold, so c.Cold.digest() equals c.Cold.SHA256().
func (c CheckpointColdLaunchRecoveryCommand) digest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-cold-launch-recovery-command/v1", c)
}
func (c CheckpointColdLaunchRecoveryCommand) fenceDigest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-cold-launch-recovery-fence/v1", c)
}

type CheckpointColdLaunchRecoveryResult struct {
	Version             int                                 `json:"version"`
	Command             CheckpointColdLaunchRecoveryCommand `json:"command"`
	FenceSHA256         string                              `json:"fence_sha256"`
	ColdCommandSHA256   string                              `json:"cold_command_sha256"`
	TargetProfileSHA256 string                              `json:"target_profile_sha256"`
	PreparedSHA256      string                              `json:"prepared_sha256"`
	LaunchedSHA256      string                              `json:"launched_sha256"`
	HostBootID          string                              `json:"host_boot_id"`
	Helper              ProcessIdentity                     `json:"helper"`
	Process             ProcessIdentity                     `json:"process"`
	ExecutorsExited     bool                                `json:"executors_exited"`
	ResourcesRemoved    bool                                `json:"resources_removed"`
	ArtifactsRemoved    bool                                `json:"artifacts_removed"`
	CompletedAt         time.Time                           `json:"completed_at"`
}

func (r CheckpointColdLaunchRecoveryResult) ValidFor(c CheckpointColdLaunchRecoveryCommand) bool {
	return c.Valid() && r.Version == 1 && r.Command.SHA256() == c.digest() && r.FenceSHA256 == c.fenceDigest() && r.ColdCommandSHA256 == c.Cold.digest() && digestPattern.MatchString(r.TargetProfileSHA256) && digestPattern.MatchString(r.PreparedSHA256) && digestPattern.MatchString(r.LaunchedSHA256) && r.HostBootID == c.Cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID && r.Helper.Valid() && r.Process.Valid() && r.Helper.PID != r.Process.PID && r.ExecutorsExited && r.ResourcesRemoved && r.ArtifactsRemoved && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(c.IssuedAt) && checkpointPrelaunchBounded(r)
}
