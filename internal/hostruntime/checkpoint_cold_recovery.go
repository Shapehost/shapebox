package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"time"
)

const CheckpointColdDiskConsistency = "crash_consistent"

// CheckpointColdRecoveryCommand authorizes a new disk owner and ordinary boot.
// The authenticated disk pair is inside Abort; memory/state are never boot inputs.
// Target profile and actual compatibility are helper-derived result evidence.
type CheckpointColdRecoveryCommand struct {
	Version                 int                       `json:"version"`
	MachineCommandSHA256    string                    `json:"machine_command_sha256,omitempty"`
	Abort                   CheckpointAbortResult     `json:"abort"`
	Identity                checkpoint.ResumeIdentity `json:"identity"`
	IssuedAt                time.Time                 `json:"issued_at"`
	ProcessLossAcknowledged bool                      `json:"process_loss_acknowledged"`
	DiskConsistency         string                    `json:"disk_consistency"`
}

func (c CheckpointColdRecoveryCommand) Valid() bool {
	if c.Version != 1 || !c.Abort.validSelf() || !c.ProcessLossAcknowledged || c.DiskConsistency != CheckpointColdDiskConsistency || !checkpointTime(c.IssuedAt) || c.IssuedAt.Before(c.Abort.CompletedAt) || (c.MachineCommandSHA256 != "" && !digestPattern.MatchString(c.MachineCommandSHA256)) || !checkpointPrelaunchBounded(c) {
		return false
	}
	r := c.Identity
	old := c.Abort.Command.Resume
	s := old.Manifest.Source
	if r.CommandSHA256 != "" || !operationPattern.MatchString(r.OperationID) || !operationPattern.MatchString(r.AssignmentID) || r.AssignmentEpoch != 1 || !digestPattern.MatchString(r.NodeGenerationSHA256) || r.MachineGeneration != old.Identity.MachineGeneration+1 || r.MachineGeneration > 1024 {
		return false
	}
	for _, id := range []string{old.Identity.OperationID, c.Abort.Command.OperationID, s.StartOperationID, s.SuspendOperationID, s.DiskOwnerOperationID} {
		if r.OperationID == id {
			return false
		}
	}
	return r.AssignmentID != old.Identity.AssignmentID && r.AssignmentID != s.AssignmentID
}
func (c CheckpointColdRecoveryCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return c.digest()
}

// digest is SHA256 for a command the caller has already validated. Each cold
// result, disposal and recovery embeds this command and its abort chain;
// re-validating it per derived digest compounded the cost per nesting level.
func (c CheckpointColdRecoveryCommand) digest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-cold-recovery-command/v1", c)
}
func (c CheckpointColdRecoveryCommand) ColdIdentity() checkpoint.ResumeIdentity {
	r := c.Identity
	r.CommandSHA256 = c.SHA256()
	return r
}

// ColdCompatibilityMatches preserves the bounded physical/runtime environment,
// permitting CPU/microcode changes because this path does not restore RAM.
func ColdCompatibilityMatches(source, current checkpoint.Compatibility) bool {
	if !source.Valid() || !current.Valid() {
		return false
	}
	a, b := source, current
	a.CPUFingerprintSHA256 = b.CPUFingerprintSHA256
	a.MicrocodeFingerprintSHA256 = b.MicrocodeFingerprintSHA256
	return a == b
}

type CheckpointColdRecoveryResult struct {
	Version              int                           `json:"version"`
	Command              CheckpointColdRecoveryCommand `json:"command"`
	Status               PersistentStatus              `json:"status"`
	Runtime              checkpoint.RuntimeIdentity    `json:"runtime"`
	CurrentCompatibility checkpoint.Compatibility      `json:"current_compatibility"`
	CompletedAt          time.Time                     `json:"completed_at"`
	ProcessStateLost     bool                          `json:"process_state_lost"`
}

func (r CheckpointColdRecoveryResult) ValidFor(c CheckpointColdRecoveryCommand) bool {
	if !c.Valid() || r.Version != 1 {
		return false
	}
	commandSHA := c.digest()
	if r.Command.SHA256() != commandSHA || !r.ProcessStateLost || !checkpointPrelaunchBounded(r) {
		return false
	}
	s := r.Status
	m := c.Abort.Command.Resume.Manifest
	if !ColdCompatibilityMatches(m.Compatibility, r.CurrentCompatibility) || !s.ValidObservation() || s.State != "running" || !s.StartedSuccessfully() || s.OperationID != c.Identity.OperationID || s.CommandSHA256 != commandSHA || !digestPattern.MatchString(s.ProfileSHA256) || s.NetworkMode != m.Source.NetworkMode || s.GuestBootID == m.Source.GuestBootID || s.RuntimeProfile == nil || *s.RuntimeProfile != m.Resources || s.RuntimeProfileSHA256 != m.Resources.SHA256() || !checkpointTime(s.StartedAt) || s.StartedAt.Before(c.IssuedAt) || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(s.StartedAt) {
		return false
	}
	return checkpointRuntimeMatches(r.Runtime, c.Identity.OperationID, commandSHA, r.CurrentCompatibility.HostBootID)
}
