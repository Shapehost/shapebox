package hostruntime

import (
	"context"
	"encoding/json"
)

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

// Called only inside the authorized source callback with the owner locked.
// The caller supplies the validated fleet snapshot. No fleet lock may be
// acquired here. A lost write response leaves the same permanent hold.
func (f *PersistentFleet) claimDamageSuccessor(ctx context.Context, entries map[string]fleetEntry, cmd CheckpointDamageRecoveryCommand, authorized func() error) error {
	if authorized == nil {
		return ErrInvalid
	}
	target, err := f.planDamageSuccessor(entries, cmd)
	if err != nil {
		return err
	}
	claim := damageRecoveryClaim{Version: 1, Command: cmd, Target: target, TargetSHA256: snapshotHash(target)}
	if !claim.valid() {
		return ErrRecoveryRequired
	}
	resume := cmd.Candidate.Fence.Command.Resume()
	id := resume.Identity.OperationID
	p := f.ownerProfile(entries[resume.Manifest.Source.StartOperationID])
	j, err := openCheckpointJournal(p.Workspace)
	if err != nil {
		return err
	}
	defer j.Close()
	g, err := readCheckpointDamageProjectionIn(ctx, j, p, resume)
	if err != nil {
		return err
	}
	if g.damageClaim != nil || len(g.damageFenced) != 1 || g.damageFenced[id].SHA256() != cmd.Candidate.FenceSHA256 {
		return ErrRecoveryRequired
	}
	latest, err := currentSuspendedCapture(g)
	if err != nil || latest == nil || latest.Manifest.SHA256() != resume.ManifestSHA256 {
		return ErrRecoveryRequired
	}
	if _, err = checkpointDamageFenceAdmissible(p, resume, g); err != nil {
		return err
	}
	names, err := j.names(8192)
	if err != nil || len(names) >= 8192 {
		return ErrRecoveryRequired
	}
	if err = authorized(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = j.sync(); err != nil {
		return err
	}
	return j.write(id+damageClaimSuffix, claim)
}
