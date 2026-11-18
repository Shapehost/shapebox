package hostruntime

import "time"

// CheckpointColdContainedRecoveryCommand authorizes collection of an exactly
// attested leaf cgroup after its helper has died; it never invents a process identity.
type CheckpointColdContainedRecoveryCommand struct {
	TerminationAcknowledged    bool                          `json:"termination_acknowledged"`
	Version                    int                           `json:"version"`
	OperationID                string                        `json:"operation_id"`
	Cold                       CheckpointColdRecoveryCommand `json:"cold"`
	IssuedAt                   time.Time                     `json:"issued_at"`
	TargetDataLossAcknowledged bool                          `json:"target_data_loss_acknowledged"`
}

func (c CheckpointColdContainedRecoveryCommand) Valid() bool {
	if !c.TerminationAcknowledged || c.Version != 1 || !c.TargetDataLossAcknowledged || !c.Cold.Valid() || !operationPattern.MatchString(c.OperationID) || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(c.Cold.IssuedAt) || !checkpointPrelaunchBounded(c) {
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
func (c CheckpointColdContainedRecoveryCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return c.digest()
}
func (c CheckpointColdContainedRecoveryCommand) FenceSHA256() string {
	if !c.Valid() {
		return ""
	}
	return c.fenceDigest()
}

// digest and fenceDigest are SHA256 and FenceSHA256 for an already validated
// command; c.Valid() covers c.Cold, so c.Cold.digest() equals c.Cold.SHA256().
func (c CheckpointColdContainedRecoveryCommand) digest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-cold-contained-recovery-command/v1", c)
}
func (c CheckpointColdContainedRecoveryCommand) fenceDigest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-cold-contained-recovery-fence/v1", c)
}

type CheckpointColdContainedRecoveryResult struct {
	Version             int                                    `json:"version"`
	Command             CheckpointColdContainedRecoveryCommand `json:"command"`
	FenceSHA256         string                                 `json:"fence_sha256"`
	ColdCommandSHA256   string                                 `json:"cold_command_sha256"`
	TargetProfileSHA256 string                                 `json:"target_profile_sha256"`
	PreparedSHA256      string                                 `json:"prepared_sha256"`
	ContainmentSHA256   string                                 `json:"containment_sha256"`
	HostBootID          string                                 `json:"host_boot_id"`
	Helper              ProcessIdentity                        `json:"helper"`
	Cgroup              ObjectIdentity                         `json:"cgroup"`
	KillRequestedAt     time.Time                              `json:"kill_requested_at"`
	DrainedAt           time.Time                              `json:"drained_at"`
	KillIssued          bool                                   `json:"kill_issued"`
	HelperExited        bool                                   `json:"helper_exited"`
	ResourcesRemoved    bool                                   `json:"resources_removed"`
	ArtifactsRemoved    bool                                   `json:"artifacts_removed"`
	CompletedAt         time.Time                              `json:"completed_at"`
}

func (r CheckpointColdContainedRecoveryResult) ValidFor(c CheckpointColdContainedRecoveryCommand) bool {
	return c.Valid() && r.Version == 1 && r.Command.SHA256() == c.digest() && r.FenceSHA256 == c.fenceDigest() && r.ColdCommandSHA256 == c.Cold.digest() && digestPattern.MatchString(r.TargetProfileSHA256) && digestPattern.MatchString(r.PreparedSHA256) && digestPattern.MatchString(r.ContainmentSHA256) && r.HostBootID == c.Cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID && r.Helper.Valid() && r.Cgroup.Valid() && r.HelperExited && r.KillIssued && checkpointTime(r.KillRequestedAt) && !r.KillRequestedAt.Before(c.IssuedAt) && checkpointTime(r.DrainedAt) && !r.DrainedAt.Before(r.KillRequestedAt) && !r.CompletedAt.Before(r.DrainedAt) && r.ResourcesRemoved && r.ArtifactsRemoved && checkpointTime(r.CompletedAt) && !r.CompletedAt.Before(c.IssuedAt) && checkpointPrelaunchBounded(r)
}
