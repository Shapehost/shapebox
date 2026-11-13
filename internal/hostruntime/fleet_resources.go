package hostruntime

// fleetResources counts compute for active owners and disk for all retained
// owners, regardless of how many immutable restart routes reference an owner.
type fleetResources struct{ VCPUs, MemoryMiB, DiskMiB int64 }

func (r fleetResources) fits(l FleetLimits) bool {
	return l.Valid() && r.VCPUs >= 0 && r.MemoryMiB >= 0 && r.DiskMiB >= 0 && r.VCPUs <= l.VCPUs && r.MemoryMiB <= l.MemoryMiB && r.DiskMiB <= l.DiskMiB
}
func sumFleetResources(entries map[string]fleetEntry, active, retained map[string]bool) fleetResources {
	var r fleetResources
	for owner := range retained {
		shape := effectiveRuntimeProfile(entries[owner].RuntimeProfile)
		r.DiskMiB += shape.DiskBudgetMiB()
	}
	for owner := range active {
		shape := effectiveRuntimeProfile(entries[owner].RuntimeProfile)
		r.VCPUs += shape.VCPUs
		r.MemoryMiB += shape.MemoryBudgetMiB()
	}
	return r
}
func sameFleetEntry(a, b fleetEntry) bool {
	if !sameRuntimeProfile(a.RuntimeProfile, b.RuntimeProfile) {
		return false
	}
	a.RuntimeProfile = nil
	b.RuntimeProfile = nil
	return a == b
}
