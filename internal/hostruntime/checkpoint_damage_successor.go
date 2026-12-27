package hostruntime

import "os"

// planDamageSuccessor consumes one validated entriesAt snapshot. The
// trial requires a live warm alias. The caller must still check retired routes, history, capacity and the
// durable source claim under lock. Never publish this as a start route.
func (f *PersistentFleet) planDamageSuccessor(fleet *os.File, entries map[string]fleetEntry, cmd CheckpointDamageRecoveryCommand) (fleetEntry, error) {
	var zero fleetEntry
	hash := cmd.SHA256()
	if hash == "" || !f.limits.Valid() {
		return zero, ErrInvalid
	}
	id := cmd.Candidate.Identity.OperationID
	if _, exists := entries[id]; exists {
		return zero, ErrRecoveryRequired
	}
	// Absence from the live map cannot prove an operation ID is fresh.
	// Publication must repeat this provisional check under the fleet lock.
	if err := f.refuseRetiredRouteReuse(entries, id); err != nil {
		return zero, err
	}
	resume := cmd.Candidate.Fence.Command.Resume()
	source := resume.Manifest.Source
	start, ok := entries[source.StartOperationID]
	shape := resume.Manifest.Resources
	if !ok || !f.validRouteRecord(start, source.StartOperationID) || start.Owner != source.DiskOwnerOperationID ||
		start.CommandSHA256 != source.StartCommandSHA256 || start.NetworkMode != source.NetworkMode ||
		profileHash(f.ownerProfile(start)) != resume.ProfileSHA256 || !f.p.supportsRuntimeProfile(&shape) ||
		effectiveRuntimeProfile(start.RuntimeProfile) != shape {
		return zero, ErrProfileConflict
	}
	alias, ok := entries[resume.Identity.OperationID]
	if !ok || !sameFleetEntry(alias, warmResumeRoute(start, resume)) {
		return zero, ErrRecoveryRequired
	}
	uid, identityErr := f.routeIdentityAt(fleet, entries, id)
	if identityErr != nil {
		return zero, identityErr
	}
	if uid >= f.limits.UIDBase+1024 {
		return zero, ErrRecoveryRequired
	}
	return fleetEntry{Version: 1, OperationID: id, Owner: id, CommandSHA256: hash,
		ProfileSHA256: profileHash(f.p), RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(),
		NetworkMode: source.NetworkMode, RuntimeUID: uid, RuntimeGID: f.limits.GIDBase + (uid - f.limits.UIDBase)}, nil
}
