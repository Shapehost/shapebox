package hostruntime

import (
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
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
	return checkpointDamageFenceHash("shapebox/checkpoint-damage-recovery-command/v1", c)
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

// CheckpointDamageRecoveryResult is historical proof of a new disk boot.
// It cannot authorize execution, prove current liveness or release the source.
type CheckpointDamageRecoveryResult struct {
	Version              int                             `json:"version"`
	Command              CheckpointDamageRecoveryCommand `json:"command"`
	Status               PersistentStatus                `json:"status"`
	Runtime              checkpoint.RuntimeIdentity      `json:"runtime"`
	CurrentCompatibility checkpoint.Compatibility        `json:"current_compatibility"`
	CompletedAt          time.Time                       `json:"completed_at"`
	ProcessStateLost     bool                            `json:"process_state_lost"`
}

func (r CheckpointDamageRecoveryResult) ValidFor(c CheckpointDamageRecoveryCommand) bool {
	h := c.SHA256()
	if h == "" || r.Version != 1 || !r.ProcessStateLost || r.Command.SHA256() != h || !checkpointPrelaunchBounded(r) {
		return false
	}
	m := c.Candidate.Fence.Command.Resume().Manifest
	id := c.Candidate.Identity.OperationID
	s := r.Status
	if !ColdCompatibilityMatches(m.Compatibility, r.CurrentCompatibility) || s.State != "running" || !s.ValidObservation() ||
		s.OperationID != id || s.CommandSHA256 != h || s.NetworkMode != m.Source.NetworkMode || s.GuestBootID == m.Source.GuestBootID ||
		s.RuntimeProfile == nil || *s.RuntimeProfile != m.Resources || s.RuntimeProfileSHA256 != m.Resources.SHA256() || s.Evidence.RuntimeUID < 65536 || s.Evidence.CheckpointNetwork != nil {
		return false
	}
	if !checkpointTime(s.StartedAt) || s.StartedAt.Before(c.Candidate.IssuedAt) || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(s.StartedAt) {
		return false
	}
	return checkpointRuntimeMatches(r.Runtime, id, h, r.CurrentCompatibility.HostBootID)
}

// The control plane lacks the local workspace path and allocated UID.
// Match both against the reservation before accepting a local receipt.
func (f *PersistentFleet) damageResultMatchesClaim(r CheckpointDamageRecoveryResult, claim damageRecoveryClaim) bool {
	target := claim.Target
	return claim.valid() && f.validRouteRecord(target, target.OperationID) && r.ValidFor(claim.Command) &&
		r.Status.Evidence.RuntimeUID == target.RuntimeUID && r.Status.ProfileSHA256 == profileHash(f.ownerProfile(target))
}

// MatchesRuntimeObservation binds a later report to a completed disk boot.
// It does not establish that the assignment is still current.
func (r CheckpointDamageRecoveryResult) MatchesRuntimeObservation(s PersistentStatus) bool {
	first := r.Status
	return r.ValidFor(r.Command) && s.ValidObservation() && (s.StoppedAt == nil || !s.StoppedAt.Before(r.CompletedAt)) && s.StartedSuccessfully() && s.Evidence.CheckpointNetwork == nil &&
		s.GuestBootID == first.GuestBootID && s.StartedAt.Equal(first.StartedAt) &&
		s.OperationID == first.OperationID && s.CommandSHA256 == first.CommandSHA256 &&
		s.ProfileSHA256 == first.ProfileSHA256 && s.NetworkMode == first.NetworkMode &&
		s.Evidence.RuntimeUID == first.Evidence.RuntimeUID &&
		s.RuntimeProfile != nil && first.RuntimeProfile != nil && *s.RuntimeProfile == *first.RuntimeProfile && s.RuntimeProfileSHA256 == first.RuntimeProfileSHA256
}

// SHA256 distinguishes different runtime proofs for the same recovery command.
func (r CheckpointDamageRecoveryResult) SHA256() string {
	if !r.ValidFor(r.Command) {
		return ""
	}
	return checkpointPrelaunchHash("shapebox/checkpoint-damage-recovery-result/v1", r)
}

// DamageStartupRef locates an already authorized attempt. It grants no
// permission to start a process, acquire a workspace or change ownership.
type DamageStartupRef struct {
	OperationID   string `json:"operation_id"`
	CommandSHA256 string `json:"command_sha256"`
}

func (q DamageStartupRef) Valid() bool {
	return operationPattern.MatchString(q.OperationID) && digestPattern.MatchString(q.CommandSHA256)
}

func (q DamageStartupRef) Matches(r CheckpointDamageRecoveryResult, node string) bool {
	return q.Valid() && node != "" && r.ValidFor(r.Command) && r.Status.OperationID == q.OperationID && r.Command.SHA256() == q.CommandSHA256 && r.Command.Candidate.Fence.Command.Resume().Manifest.Source.NodeID == node
}
