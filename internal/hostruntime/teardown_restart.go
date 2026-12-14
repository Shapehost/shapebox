package hostruntime

// RestartProfile inherits the original route except for the start identity
// and the restore marker. prepareRestartHandoff clones both disks before
// retiring the predecessor, so adjacent generations cannot share an inode.
func validForkRestart(r restartRecord, remaining int, original, current RecoveryFleetRoute, previous, next PersistentOwnership, stopped, running PersistentStatus) bool {
	want := fleetEntry(original)
	want.OperationID, want.CommandSHA256, want.RestoreManifestSHA256 = r.Spec.OperationID, r.Spec.CommandSHA256, ""
	if r.Spec.Generation != int64(remaining+1) || r.Spec.OperationID != running.OperationID ||
		!sameFleetEntry(want, fleetEntry(current)) || !sameRuntimeProfile(r.RuntimeProfile, original.RuntimeProfile) ||
		r.RuntimeProfileSHA256 != original.RuntimeProfileSHA256 || next.RuntimeProfileSHA256 != previous.RuntimeProfileSHA256 ||
		stopped.StoppedAt == nil || r.PreparedAt.Before(*stopped.StoppedAt) || running.StartedAt.Before(r.PreparedAt) ||
		next.PreparedAtUTC.Before(running.StartedAt) || next.RootSize != previous.RootSize || next.DataSize != previous.DataSize {
		return false
	}
	for _, disk := range []ObjectIdentity{next.RootDisk, next.DataDisk} {
		if disk.Device != previous.RootDisk.Device || disk.Device != previous.DataDisk.Device ||
			disk == previous.RootDisk || disk == previous.DataDisk {
			return false
		}
	}
	return true
}

// LaunchedOwnership.Validate checks the preparation digest and lower bound.
// A deleted restart chain also needs the upper bound for every launch,
// including the original fork. A later stop cannot cover a previous launch.
func forkLaunchWithinStop(prepared PersistentOwnership, launched LaunchedOwnership, stop PersistentStatus) bool {
	return stop.StoppedAt != nil && !prepared.PreparedAtUTC.Before(stop.StartedAt) &&
		!launched.LaunchedAt.Before(prepared.PreparedAtUTC) && !launched.LaunchedAt.After(*stop.StoppedAt)
}
