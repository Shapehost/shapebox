package hostruntime

import (
	"context"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Account for successors absent from the live route map. Their disks
// already appear in the source projection. Never give these entries to
// a route reader or derive a manager from them.
type damageReservationsUsage struct {
	ids     map[string]bool
	uids    map[uint32]bool
	compute fleetResources
}

func (u *damageReservationsUsage) add(entries map[string]fleetEntry, target fleetEntry) error {
	if target.RuntimeProfile == nil || u.ids[target.OperationID] || u.uids[target.RuntimeUID] {
		return ErrRecoveryRequired
	}
	for _, v := range entries {
		if v.OperationID == target.OperationID || v.RuntimeUID == target.RuntimeUID {
			return ErrRecoveryRequired
		}
	}
	if u.ids == nil {
		u.ids = make(map[string]bool)
		u.uids = make(map[uint32]bool)
	}
	u.ids[target.OperationID] = true
	u.uids[target.RuntimeUID] = true
	u.compute.VCPUs += target.RuntimeProfile.VCPUs
	u.compute.MemoryMiB += target.RuntimeProfile.MemoryBudgetMiB()
	return nil
}

// The general projection stays strict. For a held claim only, independently
// verify the recorded exit and the still-missing manifest under the store
// lock. No other unreadable history is eligible for this accounting path.
func (f *PersistentFleet) fleetCheckpointUsage(entries map[string]fleetEntry, owner string, p Profile) (checkpointProjection, error) {
	var zero checkpointProjection
	j, err := openCheckpointJournal(p.Workspace)
	if err != nil {
		return zero, err
	}
	defer j.Close()
	claim, err := f.damageReservationIn(j, owner, entries)
	if err != nil {
		return zero, err
	}
	if claim == nil {
		g, e := readCheckpointAccountingProjectionJ(f.ctx, j, p)
		if g.damageClaim != nil {
			return zero, ErrRecoveryRequired
		}
		return g, e
	}
	ctx, cancel := context.WithTimeout(f.ctx, executiongrant.CheckpointMaxLifetime)
	defer cancel()
	resume := claim.Command.Candidate.Fence.Command.Resume()
	source := resume.Manifest.Source
	start, ok := entries[source.StartOperationID]
	alias, live := entries[resume.Identity.OperationID]
	if !ok || !live || source.DiskOwnerOperationID != owner || start.Owner != owner || start.CommandSHA256 != source.StartCommandSHA256 || profileHash(p) != resume.ProfileSHA256 || !sameFleetEntry(alias, warmResumeRoute(start, resume)) || !f.validRouteRecord(claim.Target, claim.Target.OperationID) {
		return zero, ErrRecoveryRequired
	}
	if err = f.refuseRetiredRouteReuse(entries, claim.Target.OperationID); err != nil {
		return zero, err
	}
	missing := claim.Command.Candidate.Fence.Diagnosis.Objects[4].State == checkpoint.ObjectMissing
	var g checkpointProjection
	if missing {
		g, err = readCheckpointDamageProjectionIn(ctx, j, p, resume)
	} else {
		g, err = readCheckpointAccountingProjectionJ(checkpoint.ReadOnlyContext(ctx), j, p)
	}
	if err != nil {
		return zero, err
	}
	if g.damageClaim == nil || snapshotHash(*g.damageClaim) != snapshotHash(*claim) || missing && (g.damaged != source.SuspendOperationID || !g.damageSourceActive) {
		return zero, ErrRecoveryRequired
	}
	if !g.present || !g.active || g.diskMiB < claim.Target.RuntimeProfile.DiskBudgetMiB() || len(g.transitionOwners) != 0 || len(g.transitionAuthorizations) != 0 || len(g.transitionPredecessorDisposed) != 0 {
		return zero, ErrRecoveryRequired
	}
	latest, err := currentSuspendedCapture(g)
	if err != nil || latest == nil || latest.Manifest.SHA256() != resume.ManifestSHA256 {
		return zero, ErrRecoveryRequired
	}
	suspended, err := checkpointDamageFenceAdmissible(p, resume, g)
	if err != nil {
		return zero, err
	}
	store, err := checkpoint.OpenReader(filepath.Join(p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		return zero, err
	}
	defer store.Close()
	if err = verifyReservedDamageSource(ctx, store, claim.Command, suspended.SourceExit); err != nil {
		return zero, err
	}
	if sameJournalEntry(j.root, checkpointJournalName, j.dir) != nil {
		return zero, ErrRecoveryRequired
	}
	return g, ctx.Err()
}

// Do not accept a missing-manifest reservation on the exit record alone.
// This is an additional hold check, never sufficient authority to boot.
func verifyReservedDamageSource(ctx context.Context, store *checkpoint.Reader, cmd CheckpointDamageRecoveryCommand, exit checkpoint.ExitProof) error {
	if !cmd.Valid() {
		return ErrRecoveryRequired
	}
	fence := cmd.Candidate.Fence
	verify := store.VerifyDamageSourceExit
	if fence.Diagnosis.Objects[4].State == checkpoint.ObjectMissing {
		verify = store.VerifyMissingManifestHold
	}
	return verify(checkpoint.ReadOnlyContext(ctx), fence.Command.Resume().Manifest, fence.Diagnosis, exit)
}
