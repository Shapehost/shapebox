//go:build linux

package hostruntime

import "os"

// Both locks are held. Account the source from the projection just read
// under its journal descriptor. Ordinary admission would inspect that
// manager again and cannot read a damaged capture's manifest.
func (f *PersistentFleet) admitDamageClaim(fleet *os.File, entries map[string]fleetEntry, source, target fleetEntry, g checkpointProjection) error {
	if !g.present || g.damageClaim != nil || target.RuntimeProfile == nil || g.active && g.damaged == "" {
		return ErrRecoveryRequired
	}
	if f.checkpointActivities[target.Owner] != nil {
		return ErrBusy
	}
	aborts, err := readPublicationImportAborts(f.p.Workspace)
	if err != nil {
		return err
	}
	if _, exists := aborts[target.Owner]; exists {
		return ErrProfileConflict
	}
	for _, owner := range []string{source.Owner, target.Owner} {
		if pending, err := f.snapshotOwnerPending(owner); err != nil {
			return err
		} else if pending {
			return ErrRecoveryRequired
		}
	}
	peers := make(map[string]fleetEntry, len(entries))
	for id, v := range entries {
		if v.Owner == source.Owner {
			if checkpointRoutePending(v, g) {
				return ErrRecoveryRequired
			}
			continue
		}
		peers[id] = v
	}
	// A peer checkpoint worker may need the fleet lock before releasing
	// its manager. Do not wait on it with both locks held.
	for owner, activity := range f.checkpointActivities {
		if owner != source.Owner && activity != nil {
			return ErrBusy
		}
	}
	// Includes all retained peer disks, pending starts, snapshots and exports.
	_, _, usage, err := f.resourceUsageAt(fleet, peers)
	if err != nil {
		return err
	}
	shape := *target.RuntimeProfile
	usage.DiskMiB += g.diskMiB + effectiveRuntimeProfile(source.RuntimeProfile).DiskBudgetMiB() + shape.DiskBudgetMiB()
	usage.VCPUs += shape.VCPUs
	usage.MemoryMiB += shape.MemoryBudgetMiB()
	// Keep the entire precautionary source hold when capture metadata
	// is missing. A validated source exit alone cannot release that hold.
	if g.active {
		prior := effectiveRuntimeProfile(source.RuntimeProfile)
		usage.VCPUs += prior.VCPUs
		usage.MemoryMiB += prior.MemoryBudgetMiB()
	}
	if !usage.fits(f.limits) {
		return ErrBusy
	}
	return f.qualificationResourceCapacity(usage.MemoryMiB, usage.DiskMiB)
}
