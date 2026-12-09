package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"strings"
	"time"
)

// TransitionResumeCommand carries the original immutable checkpoint and both
// environment preimages. No historical generation is rewritten for execution.
// Shape validation is not policy approval or fresh prepared-session authority.
type TransitionResumeCommand struct {
	TargetArtifactPolicyID string                           `json:"target_artifact_policy_id"`
	Version                int                              `json:"version"`
	PreparationID          string                           `json:"preparation_id"`
	ProfileSHA256          string                           `json:"profile_sha256"`
	MachineCommandSHA256   string                           `json:"machine_command_sha256,omitempty"`
	Manifest               checkpoint.Manifest              `json:"manifest"`
	ManifestSHA256         string                           `json:"manifest_sha256"`
	Identity               checkpoint.ResumeIdentity        `json:"identity"`
	PriorOwnership         checkpoint.Ownership             `json:"prior_ownership"`
	Proof                  checkpoint.ResumeTransitionProof `json:"proof"`
	Policy                 CheckpointTransitionPolicy       `json:"policy"`
	Evidence               CheckpointTransitionEvidence     `json:"evidence"`
	CurrentCompatibility   checkpoint.Compatibility         `json:"current_compatibility"`
	IssuedAt               time.Time                        `json:"issued_at"`
}

func (c TransitionResumeCommand) Valid() bool {
	if c.Version != 1 || len(c.TargetArtifactPolicyID) == 0 || len(c.TargetArtifactPolicyID) > 128 || strings.ContainsRune(c.TargetArtifactPolicyID, 0) || !operationPattern.MatchString(c.PreparationID) || !digestPattern.MatchString(c.ProfileSHA256) || c.ProfileSHA256 != c.Manifest.Source.ProfileSHA256 || (c.MachineCommandSHA256 != "" && !digestPattern.MatchString(c.MachineCommandSHA256)) || c.Identity.CommandSHA256 != "" || !c.Manifest.Valid() || c.ManifestSHA256 != c.Manifest.SHA256() || !checkpointTime(c.IssuedAt) || !c.Policy.ValidAt(c.IssuedAt) || c.IssuedAt.Before(c.Manifest.CreatedAt) || ValidateCheckpointTransitionDiff(c.Policy, c.Evidence) != nil {
		return false
	}
	identity := c.Identity
	// Only the command's self-hash slot is filled for shape validation. All actual
	// source, target, prior-history and operation identities remain untouched.
	identity.CommandSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if !c.Proof.ValidFor(c.Manifest, c.PriorOwnership, identity) {
		return false
	}
	e := c.Evidence
	return c.Proof.PolicySHA256 == c.Policy.SHA256() && c.Proof.EvidenceSHA256 == e.SHA256() && e.CheckpointID == c.Manifest.CheckpointID && e.ManifestSHA256 == c.ManifestSHA256 && e.NodeID == c.Manifest.Source.NodeID && e.ExpectedOwnershipSHA256 == checkpoint.OwnershipSHA256(c.PriorOwnership) && e.SourceNodeGenerationSHA256 == c.Proof.SourceNodeGenerationSHA256 && e.TargetNodeGenerationSHA256 == c.Proof.TargetNodeGenerationSHA256 && e.Source.Compatibility == c.Manifest.Compatibility && e.Target.Compatibility == c.CurrentCompatibility && c.CurrentCompatibility == c.Manifest.Compatibility && !c.IssuedAt.Before(c.PriorOwnership.RetiredAttempts[len(c.PriorOwnership.RetiredAttempts)-1].RetiredAt) && checkpointPrelaunchBounded(c)
}
func (c TransitionResumeCommand) SHA256() string {
	if !c.Valid() {
		return ""
	}
	return c.digest()
}

// digest is SHA256 for a command the caller has already validated. Each
// enclosing transition DTO embeds this command, so re-validating it for every
// derived digest multiplied the cost at every nesting level.
func (c TransitionResumeCommand) digest() string {
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-resume-command/v1", c)
}
func (c TransitionResumeCommand) ResumeIdentity() checkpoint.ResumeIdentity {
	r := c.Identity
	r.CommandSHA256 = c.SHA256()
	return r
}

// validResumeIdentity is ResumeIdentity for an already validated command.
func (c TransitionResumeCommand) validResumeIdentity() checkpoint.ResumeIdentity {
	r := c.Identity
	r.CommandSHA256 = c.digest()
	return r
}

type TransitionResumeResult struct {
	ExecutionSHA256 string                     `json:"execution_sha256"`
	Version         int                        `json:"version"`
	Command         TransitionResumeCommand    `json:"command"`
	Status          PersistentStatus           `json:"status"`
	Runtime         checkpoint.RuntimeIdentity `json:"runtime"`
	CompletedAt     time.Time                  `json:"completed_at"`
}

func (r TransitionResumeResult) ValidFor(c TransitionResumeCommand) bool {
	s, m := r.Status, c.Manifest
	if !c.Valid() || !digestPattern.MatchString(r.ExecutionSHA256) || r.Version != 1 || r.Command.SHA256() != c.SHA256() || !s.ValidObservation() || s.State != "running" || !s.StartedSuccessfully() || s.OperationID != c.Identity.OperationID || s.CommandSHA256 != c.SHA256() || s.NetworkMode != m.Source.NetworkMode || s.GuestBootID != m.Source.GuestBootID || s.RuntimeProfile == nil || *s.RuntimeProfile != m.Resources || s.RuntimeProfileSHA256 != m.Source.RuntimeProfileSHA256 || s.ProfileSHA256 != c.ProfileSHA256 || !checkpointTime(s.StartedAt) || s.StartedAt.Before(c.IssuedAt) || !checkpointTime(r.CompletedAt) || r.CompletedAt.Before(s.StartedAt) {
		return false
	}
	return checkpointPrelaunchBounded(r) && transitionNetworkResumeValid(c, s.Evidence) && checkpointRuntimeMatches(r.Runtime, c.Identity.OperationID, c.SHA256(), c.CurrentCompatibility.HostBootID)
}
func (r TransitionResumeResult) SHA256() string {
	if !r.ValidFor(r.Command) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-resume-result/v1", r)
}
func transitionNetworkResumeValid(c TransitionResumeCommand, e Evidence) bool {
	if c.Manifest.Source.NetworkMode == "isolated_no_nic" {
		return e.CheckpointNetwork == nil
	}
	p := e.CheckpointNetwork
	if p == nil || c.Manifest.Network == nil || !e.NetworkRebind || !persistentNetworkPassed(e.Network) {
		return false
	}
	return transitionNetworkProofValid(c, *p)
}

// transitionNetworkRequestValid is checkpointNetworkRequestValid for a
// transition resume: the request the launch journals in checkpoint-network
// before its spawn (prepareCheckpointNetwork).
func transitionNetworkRequestValid(c TransitionResumeCommand, s PersistentNetworkStage, q guestprotocol.NetworkRebindRequest) bool {
	source := c.Manifest.Network
	if source == nil {
		return false
	}
	target := guestprotocol.NetworkConfig{Slot: q.TargetConfig.Slot, GuestCIDR: s.Config.GuestCIDR, Gateway: s.Config.Gateway, MAC: s.Config.MAC, GatewayMAC: s.GatewayMAC}
	return s.Version == 1 && s.OperationID == c.Identity.OperationID && digestPattern.MatchString(s.ClaimSHA256) && q.Valid() && q.ResumeOperationID == c.Identity.OperationID && q.ResumeCommandSHA256 == c.SHA256() && q.RuntimeID == c.Identity.OperationID && q.GuestBootID == c.Manifest.Source.GuestBootID && q.AgentEpoch == source.AgentEpoch && q.Generation == source.RebindSequence+1 && q.SourceConfig == source.Config && q.TargetConfig == target && s.Config == persistentPoolAddresses(q.TargetConfig.Slot).PersistentNetworkConfig && q.ClaimSHA256 == s.ClaimSHA256
}
func transitionNetworkProofValid(c TransitionResumeCommand, p CheckpointNetworkEvidence) bool {
	return p.Version == 1 && transitionNetworkRequestValid(c, p.Stage, p.Request) && p.Acknowledgement.ValidateFor(p.Request) == nil && p.Acknowledgement.Observed.IfIndex == c.Manifest.Network.IfIndex && p.Activation.Version == 1 && p.Activation.Stage == p.Stage
}

func (r TransitionResumeResult) ValidForExecution(e TransitionResumeExecution) bool {
	return e.Valid() && r.ValidFor(e.Request.Command) && r.ExecutionSHA256 == e.SHA256() && !r.Status.StartedAt.Before(e.Preparation.PreparedAt) && r.Status.StartedAt.Before(e.Preparation.ExpiresAt)
}
