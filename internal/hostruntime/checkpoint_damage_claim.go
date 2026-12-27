package hostruntime

import (
	"encoding/json"
)

const damageAllocationJournal = "checkpoint-damage-recovery"

const damageWitnessName = "checkpoint-damage-witness.json"

const damageClaimSuffix = ".damage-recovery-claim.json"

// A claim is an unresolved reservation. It cannot authorize a boot or
// turn a retry into permission to allocate another workspace.
type damageRecoveryClaim struct {
	Version      int                             `json:"version"`
	Command      CheckpointDamageRecoveryCommand `json:"command"`
	Target       fleetEntry                      `json:"target"`
	TargetSHA256 string                          `json:"target_sha256"`
}

func (c damageRecoveryClaim) valid() bool {
	hash := c.Command.SHA256()
	target := c.Target
	next := c.Command.Candidate.Identity
	m := c.Command.Candidate.Fence.Command.Resume().Manifest
	if c.Version != 1 || hash == "" || target.Version != 1 || target.Owner != next.OperationID || target.OperationID != target.Owner ||
		target.CommandSHA256 != hash || target.RestoreManifestSHA256 != "" || !digestPattern.MatchString(target.ProfileSHA256) ||
		target.NetworkMode != m.Source.NetworkMode || target.RuntimeUID < 65536 || target.RuntimeGID < 65536 ||
		target.RuntimeProfile == nil || *target.RuntimeProfile != m.Resources || target.RuntimeProfileSHA256 != m.Resources.SHA256() ||
		c.TargetSHA256 != snapshotHash(target) {
		return false
	}
	raw, err := json.Marshal(c)
	return err == nil && len(raw) <= 65536
}
