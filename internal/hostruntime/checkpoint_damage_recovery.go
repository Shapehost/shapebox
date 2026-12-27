package hostruntime

import (
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// CheckpointDamageRecoveryCommand binds one explicitly requested disk
// recovery to the successor machine envelope. The fence alone is never a
// grant. The helper must still verify the local fence and pinned source
// under the owner lock before use.
type CheckpointDamageRecoveryCommand struct {
	Version              int                       `json:"version"`
	MachineCommandSHA256 string                    `json:"machine_command_sha256"`
	Candidate            CheckpointDamageCandidate `json:"candidate"`
}

func (c CheckpointDamageRecoveryCommand) Valid() bool {
	return c.Version == 1 && digestPattern.MatchString(c.MachineCommandSHA256) &&
		c.Candidate.Valid() && c.Candidate.Fence.Command.Resume().Version == 1 && checkpointDamageFenceBounded(c)
}

func (c CheckpointDamageRecoveryCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return checkpointDamageFenceHash("agents-cloud/checkpoint-damage-recovery-command/v1", c)
}

// VerifyGrant requires the live trusted node and generation, supplied
// independently of the command. Verification does not mutate the owner.
func (c CheckpointDamageRecoveryCommand) VerifyGrant(public, node, generation string, g executiongrant.Grant, now time.Time) error {
	hash := c.SHA256()
	next := c.Candidate.Identity
	if hash == "" || node != c.Candidate.Fence.Command.Resume().Manifest.Source.NodeID || generation != next.NodeGenerationSHA256 || g.Payload.IssuedAt.Before(c.Candidate.IssuedAt) || now.Before(g.Payload.IssuedAt) {
		return executiongrant.ErrInvalid
	}
	return executiongrant.VerifyCheckpointFor(public, g, executiongrant.CheckpointDamageRecoveryScope, hash, node, generation, next.OperationID, now)
}
