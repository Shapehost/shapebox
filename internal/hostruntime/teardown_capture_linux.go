//go:build linux

package hostruntime

import "path"

// Check every capture on the same held walk, including snapshots that
// were never restored. The owner passes have already validated each launch,
// shutdown journal, exit, retired ownership and checkpoint collection.
func (s *recoveryInventorySnapshot) inspectTeardownCaptures(q RecoveryInventoryRequest, routes map[string]RecoveryFleetRoute) error {
	counts := make(map[string]int)
	for name := range s.files {
		counts[path.Dir(name)]++
	}
	for name, f := range s.files {
		if _, member, ok := snapshotArtifactPath(name); !ok || member != "intent" {
			continue
		}
		refusal := &RecoveryInventoryRefusal{Reason: RecoveryRefusalSnapshotRecord, Path: name}
		var record snapshotRecord
		if !f.used || f.node.Snapshot == nil || f.node.Snapshot.State != RecoverySnapshotDeleted || !nodeHeldDecode(f.raw, &record) {
			return refusal
		}
		c := record.Command
		route, exists := routes[c.SourceStartOperationID]
		if !exists || route.Owner != c.DiskOwnerOperationID || route.CommandSHA256 != c.SourceStartCommandSHA256 ||
			!sameRuntimeProfile(route.RuntimeProfile, c.RuntimeProfile) || route.RuntimeProfileSHA256 != c.RuntimeProfileSHA256 ||
			c.QualifiedProfileSHA256 != q.OldGeneration.ProfileSHA256 || c.SourceNodeGenerationSHA256 != q.OldGeneration.SHA256() {
			return refusal
		}
		base := "fleet/" + route.Owner + "/"
		journal := base + checkpointJournalName
		prefix := journal + "/" + c.SourceStartOperationID
		if s.files[base+checkpointCleanupFamily+"/completed.json"] == nil && s.files[prefix+".resumed.json"] == nil {
			continue
		}
		// A direct suspend left only the original intent and start. The
		// checkpoint journal has the two suspend, three resume (including
		// exit) and two stop records. No other attempts may be present.
		if counts[base+persistentJournalName] != 2 || counts[journal] != 7 || !s.teardownWarmCapture(base, prefix, record) {
			return refusal
		}
	}
	return nil
}

// Match snapshotResumeMatches and snapshotResumeHistory after cleanup.
// The retained store ownership is now retired, so the live projection
// (which requires resume_exited) cannot be used to authenticate this state.
func (s *recoveryInventorySnapshot) teardownWarmCapture(base, prefix string, record snapshotRecord) bool {
	c := record.Command
	read := func(name string, out any) bool {
		f := s.files[name]
		return f != nil && f.used && f.node.OwnerOperationID == c.DiskOwnerOperationID && nodeHeldDecode(f.raw, out)
	}
	var cleanup CheckpointCleanupResult
	var r ResumeResult
	var stopped, original PersistentStatus
	var p PersistentOwnership
	if !read(base+checkpointCleanupFamily+"/completed.json", &cleanup) ||
		cleanup.Command.StartOperationID != c.SourceStartOperationID || record.Manifest.CreatedAt.After(cleanup.Deleted.DeletedAt) ||
		!read(prefix+".resumed.json", &r) || !read(prefix+teardownStopped, &stopped) ||
		!read(base+persistentJournalName+"/"+c.DiskOwnerOperationID+".started.json", &original) ||
		!read(base+"persistent-ownership/"+c.SourceStartOperationID+".prepared.json", &p) {
		return false
	}
	src, target := r.Command.Manifest.Source, r.Command.Identity
	if r.Command.Version != 1 || r.Command.SHA256() != c.SourceStartCommandSHA256 ||
		src.StartOperationID != c.DiskOwnerOperationID || src.DiskOwnerOperationID != c.DiskOwnerOperationID ||
		src.ProjectID != c.ProjectID || src.MachineID != c.SourceMachineID || src.NodeID != c.SourceNodeID ||
		src.ArtifactPolicyID != c.ArtifactPolicyID || src.KernelSHA256 != c.KernelSHA256 || src.InitrdSHA256 != c.InitrdSHA256 ||
		src.RootFSSHA256 != c.RootFSSHA256 || src.DataDiskSHA256 != c.DataDiskSHA256 ||
		target.MachineGeneration != c.SourceGeneration || target.AssignmentID != c.SourceAssignmentID ||
		target.AssignmentEpoch != c.SourceAssignmentEpoch || target.NodeGenerationSHA256 != c.SourceNodeGenerationSHA256 ||
		original.GuestBootID != src.GuestBootID || original.CommandSHA256 != src.StartCommandSHA256 ||
		original.NetworkMode != src.NetworkMode || original.RuntimeProfileSHA256 != src.RuntimeProfileSHA256 {
		return false
	}
	artifacts := r.Command.Manifest.Artifacts
	proof := stopped.Shutdown
	return p.RootSize == artifacts.Root.Bytes && p.DataSize == artifacts.Data.Bytes &&
		p.RuntimeProfileSHA256 == src.RuntimeProfileSHA256 && p.NetworkMode == src.NetworkMode &&
		p.RootDisk == (ObjectIdentity{record.Root.Device, record.Root.Inode}) && p.DataDisk == (ObjectIdentity{record.Data.Device, record.Data.Inode}) &&
		p.RootSize == record.Root.Bytes && p.DataSize == record.Data.Bytes &&
		stopped.Evidence.RuntimeUID == p.RuntimeUID && stopped.StoppedAt != nil && !stopped.StoppedAt.After(record.Manifest.CreatedAt) &&
		proof != nil && proof.Outcome == "guest_shutdown_observed" && proof.StopOperationID == c.StopOperationID &&
		ShutdownEvidenceSHA256(*proof) == c.ShutdownEvidenceSHA256 && proof.RootFilesystem != nil && proof.DataFilesystem != nil &&
		proof.RootFilesystem.FilesystemBytes == p.RootSize && proof.DataFilesystem.FilesystemBytes == p.DataSize
}
