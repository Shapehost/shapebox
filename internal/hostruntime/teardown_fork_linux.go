//go:build linux

package hostruntime

import "slices"

// inspectDeletedFork runs after inspectDeletion, inspectRestore and
// validatePairedSnapshots. Those readers establish the completed delete,
// the canonical local reference and both markers, the prepared sizes and
// the complete snapshot journal. Bind them to each other on this same
// pinned walk. The drain still independently checks source stop and disk
// evidence, and the planner still requires independent inventory authority.
func (s *recoveryInventorySnapshot) inspectDeletedFork(q RecoveryInventoryRequest, owner RecoveryOwnerProfile, deleted *inventoryDeletedOwner, routes map[string]RecoveryFleetRoute, prepared map[string]PersistentOwnership, launched map[string]LaunchedOwnership, stops map[string]PersistentStatus, restarts map[string]map[string]restartRecord) error {
	id := owner.OwnerOperationID
	base := "fleet/" + id + "/"
	name := base + restoreMarkerName
	refuse := func(p string) error {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalRestoreRecord, Path: p}
	}
	marker := s.files[name]
	var r snapshotRestoreRecord
	if !s.teardown || (!s.previewForkRestarts && deleted.head != id) || q.FleetProfile.Initrd == nil || marker == nil || marker.node.Restore == nil ||
		marker.node.Restore.Import() || !nodeHeldDecode(marker.raw, &r) ||
		r.Spec.ProjectID != owner.ProjectID || r.Spec.Identity.MachineID != owner.MachineID ||
		!sameFleetEntry(fleetEntry(routes[id]), snapshotRestoreRoute(q.FleetProfile, r.Spec, owner.RuntimeUID, owner.RuntimeGID)) {
		return refuse(name)
	}
	c := r.Manifest.Command
	source := RecoveryOwnerClaim{OwnerOperationID: c.DiskOwnerOperationID, ProjectID: c.ProjectID, MachineID: c.SourceMachineID}
	route := routes[c.SourceStartOperationID]
	if c.SourceMachineID == owner.MachineID || !slices.Contains(q.Owners, source) ||
		route.Owner != c.DiskOwnerOperationID || route.CommandSHA256 != c.SourceStartCommandSHA256 ||
		!sameRuntimeProfile(route.RuntimeProfile, c.RuntimeProfile) || route.RuntimeProfileSHA256 != c.RuntimeProfileSHA256 ||
		c.SourceNodeGenerationSHA256 != q.OldGeneration.SHA256() || c.QualifiedProfileSHA256 != q.OldGeneration.ProfileSHA256 {
		return refuse(name)
	}

	prefix := snapshotArtifactDirectory + "/" + c.SnapshotID
	tombstone := s.files[prefix+".deleted.json"]
	var deletion SnapshotCommand
	if tombstone == nil || tombstone.node.Snapshot == nil || tombstone.node.Snapshot.State != RecoverySnapshotDeleted ||
		tombstone.node.Snapshot.ManifestSHA256 != r.Spec.ManifestSHA256 || !nodeHeldDecode(tombstone.raw, &deletion) ||
		deletion.IssuedAt.Before(r.Manifest.CreatedAt) {
		return refuse(prefix + ".deleted.json")
	}
	// The snapshot pair and the restored disks coexisted. The source disks
	// themselves may have been deleted before the fork was created.
	p := prepared[id]
	var seals snapshotPairSeal
	if f := s.files[prefix+"/seals.json"]; f == nil || !nodeHeldDecode(f.raw, &seals) ||
		p.RuntimeProfileSHA256 != effectiveRuntimeProfile(r.Spec.RuntimeProfile).SHA256() ||
		p.PreparedAtUTC.Before(r.Manifest.CreatedAt) || seals.Root.Device != q.OldGeneration.WorkspaceDevice ||
		seals.Root.Inode == seals.Data.Inode {
		return refuse(base + restorePreparedMarkerName)
	}
	for _, disk := range []ObjectIdentity{p.RootDisk, p.DataDisk} {
		if disk.Device != seals.Root.Device || disk.Device != seals.Data.Device || disk.Inode == seals.Root.Inode || disk.Inode == seals.Data.Inode {
			return refuse(base + restorePreparedMarkerName)
		}
	}
	// RestoreSnapshot needs the ready pair, and snapshot deletion waits for
	// the prepared marker to release the reference. Reject reversed writes
	// without treating a timestamp (including a tie) as proof of a phase.
	var last int64
	for _, path := range []string{prefix + ".ready.json", snapshotRestoreDirectory + "/" + id + ".json", name, base + restorePreparedMarkerName, prefix + ".delete.json"} {
		f := s.files[path]
		if f == nil || f.stat.Mtim.Nano() < last {
			return refuse(path)
		}
		last = f.stat.Mtim.Nano()
	}

	seen := map[string]bool{}
	for _, op := range []string{c.OperationID, deletion.OperationID, c.StopOperationID, deleted.receipt.DeleteOperationID} {
		if _, routed := routes[op]; routed || seen[op] {
			return refuse(name)
		}
		seen[op] = true
	}

	// Follow only the deletion's chain back to the original restore. The
	// common reader checks all five equal restart phases and the previous
	// disk seals. Require a complete authorized stop for every generation.
	current := deleted.head
	for remaining := len(restarts); ; remaining-- {
		stop := stops[current]
		intent := base + persistentJournalName + "/" + current + ".stop-intent.json"
		if !stop.StartedSuccessfully() || stop.StoppedAt == nil || stop.Shutdown == nil ||
			stop.Evidence.RuntimeUID != owner.RuntimeUID || stop.StartedAt.Before(r.Manifest.CreatedAt) ||
			prepared[current].PreparedAtUTC.After(*stop.StoppedAt) {
			return refuse(intent)
		}
		if len(restarts) > 0 && !forkLaunchWithinStop(prepared[current], launched[current], stop) {
			return refuse(base + "persistent-ownership/" + current + ".launched.json")
		}
		op := stop.Shutdown.StopOperationID
		if _, routed := routes[op]; routed || seen[op] {
			return refuse(intent)
		}
		seen[op] = true
		stop.State, stop.StoppedAt, stop.Shutdown, stop.Evidence.CleanupVerified = "running", nil, nil, false
		if f := s.files[intent]; f == nil || f.node.ContentSHA256 != snapshotHash(stop) {
			return refuse(intent)
		}
		if remaining == 0 {
			if current != id {
				return refuse(name)
			}
			return nil
		}
		rec := restarts[current][".intent.json"]
		previous := rec.Spec.PreviousOperationID
		if !validForkRestart(rec, remaining, routes[id], routes[current], prepared[previous], prepared[current], stops[previous], stop) {
			return refuse(base + "persistent-lineage/" + current + ".intent.json")
		}
		current = previous
	}
}
