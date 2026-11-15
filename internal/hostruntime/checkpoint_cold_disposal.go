package hostruntime

import "time"

// CheckpointColdDisposalCommand fences one exact cold attempt without inventing
// a stopped runtime. The source checkpoint remains a separate cleanup debt.
type CheckpointColdDisposalCommand struct {
	Version     int                           `json:"version"`
	OperationID string                        `json:"operation_id"`
	Cold        CheckpointColdRecoveryCommand `json:"cold"`
	IssuedAt    time.Time                     `json:"issued_at"`
}

func (c CheckpointColdDisposalCommand) Valid() bool {
	if c.Version != 1 || !c.Cold.Valid() || !operationPattern.MatchString(c.OperationID) || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(c.Cold.IssuedAt) || !checkpointPrelaunchBounded(c) {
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
func (c CheckpointColdDisposalCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-cold-disposal-command/v1", c)
}
func (c CheckpointColdDisposalCommand) FenceSHA256() string {
	if !c.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-cold-disposal-fence/v1", c)
}

type CheckpointColdDisposalResult struct {
	Version     int                           `json:"version"`
	Command     CheckpointColdDisposalCommand `json:"command"`
	FenceSHA256 string                        `json:"fence_sha256"`
	// ColdCommandSHA256 is a command binding, not a claim-file existence claim.
	ColdCommandSHA256   string    `json:"cold_command_sha256"`
	TargetAllocated     bool      `json:"target_allocated"`
	TargetProfileSHA256 string    `json:"target_profile_sha256,omitempty"`
	NoLaunchVerified    bool      `json:"no_launch_verified"`
	ArtifactsRemoved    bool      `json:"artifacts_removed"`
	CompletedAt         time.Time `json:"completed_at"`
}

func (r CheckpointColdDisposalResult) ValidFor(c CheckpointColdDisposalCommand) bool {
	if !c.Valid() || r.Version != 1 || r.Command.SHA256() != c.SHA256() || r.FenceSHA256 != c.FenceSHA256() || r.ColdCommandSHA256 != c.Cold.SHA256() || !r.NoLaunchVerified || !r.ArtifactsRemoved || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(c.IssuedAt) || !checkpointPrelaunchBounded(r) {
		return false
	}
	if r.TargetAllocated {
		return digestPattern.MatchString(r.TargetProfileSHA256)
	}
	return r.TargetProfileSHA256 == ""
}
