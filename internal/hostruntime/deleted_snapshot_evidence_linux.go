//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// VerifyDeletedSnapshotHistoryAt inspects an existing paired-snapshots family
// beneath a caller-pinned fleet workspace. It returns evidence in snapshot ID
// order, or no evidence on any refusal. It neither opens a fleet nor performs
// the writer's replay, sync or directory creation steps. The caller retains
// the descriptor and must independently verify drain and inventory ownership.
func VerifyDeletedSnapshotHistoryAt(ctx context.Context, workspace *os.File) ([]DeletedSnapshotEvidence, error) {
	return verifyDeletedSnapshotHistoryAt(ctx, workspace, nil)
}

// VerifyDeletedSnapshotOwnersAt returns local observations sorted by original
// disk owner, solely for comparison with independent control-plane claims.
// It covers deleted snapshot sources and their locally referenced forks, not
// all fleet owners, terminal machine deletion or qualification acceptance.
// The caller retains the pinned workspace and must still prove full coverage.
func VerifyDeletedSnapshotOwnersAt(ctx context.Context, workspace *os.File) ([]RecoveryOwnerClaim, error) {
	var forks []SnapshotRestoreSpec
	history, err := verifyDeletedSnapshotHistoryAt(ctx, workspace, &forks)
	if err != nil {
		return nil, err
	}
	owners, err := deletedSnapshotOwners(history, forks)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return owners, err
}

func verifyDeletedSnapshotHistoryAt(ctx context.Context, workspace *os.File, forks *[]SnapshotRestoreSpec) ([]DeletedSnapshotEvidence, error) {
	if ctx == nil || workspace == nil {
		return nil, ErrInvalid
	}
	st, err := journalStat(workspace)
	if err != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 {
		return nil, ErrRecoveryRequired
	}
	r := deletedSnapshotReader{ctx: ctx, root: workspace, requireLocalForks: forks != nil, stats: map[string]unix.Stat_t{".": st},
		inventory: recoveryInventorySnapshot{dirs: map[string]RecoveryRootComponent{}, files: map[string]*recoveryInventoryFile{}}}
	if err := r.load(snapshotArtifactDirectory, 4096); err != nil {
		return nil, fmt.Errorf("%w: paired-snapshots: %w", ErrRecoveryRequired, err)
	}
	if err := r.load(snapshotExportDirectory, 5120); err != nil {
		return nil, fmt.Errorf("%w: snapshot-exports: %w", ErrRecoveryRequired, err)
	}
	if err := r.load(snapshotRestoreDirectory, 2048); err != nil {
		return nil, fmt.Errorf("%w: snapshot-restores: %w", ErrRecoveryRequired, err)
	}
	// The drain has no node authority. Require a single source node across
	// all local captures and exports. The inventory request supplies the
	// independent identity when the caller attributes this history.
	var first snapshotRecord
	for name, f := range r.inventory.files {
		if _, member, ok := snapshotArtifactPath(name); ok && member == "intent" {
			if !nodeHeldDecode(f.raw, &first) {
				return nil, ErrRecoveryRequired
			}
			break
		}
	}
	q := RecoveryInventoryRequest{NodeID: first.Command.SourceNodeID}
	sets, err := r.inventory.validatePairedSnapshots(q)
	if err != nil {
		return nil, err
	}
	if len(sets) == 0 {
		return nil, &RecoveryInventoryRefusal{Reason: RecoveryRefusalSnapshotRecord, Path: snapshotArtifactDirectory}
	}
	if err = r.inventory.validateSnapshotExports(q, sets); err != nil {
		return nil, err
	}
	if err = r.restores(sets, forks); err != nil {
		return nil, err
	}
	var out []DeletedSnapshotEvidence
	operations := map[string]bool{}
	for _, id := range slices.Sorted(maps.Keys(sets)) {
		set := sets[id]
		e, err := r.evidence(id, set)
		if err != nil {
			return nil, fmt.Errorf("%w: snapshot %s: %w", ErrRecoveryRequired, id, err)
		}
		for _, op := range []string{e.Capture.OperationID, e.Delete.OperationID} {
			if operations[op] {
				return nil, fmt.Errorf("%w: reused snapshot operation", ErrRecoveryRequired)
			}
			operations[op] = true
		}
		out = append(out, e)
	}
	starts := make(map[string]*DeletedSnapshotEvidence)
	for i := range out {
		item := &out[i]
		c := item.Capture
		if prior := starts[c.SourceStartOperationID]; prior != nil && !sameStoppedSnapshot(prior, item) {
			return nil, fmt.Errorf("%w: inconsistent stopped snapshot source", ErrRecoveryRequired)
		}
		starts[c.SourceStartOperationID] = item
		if operations[c.SourceStartOperationID] || operations[c.DiskOwnerOperationID] || operations[c.StopOperationID] {
			return nil, ErrRecoveryRequired
		}
	}
	if err = r.unchanged(); err != nil {
		return nil, err
	}
	return out, nil
}

func (r *deletedSnapshotReader) evidence(id string, set *inventorySnapshotSet) (DeletedSnapshotEvidence, error) {
	var zero DeletedSnapshotEvidence
	prefix := snapshotArtifactDirectory + "/" + id
	record, pair := set.record, set.pair
	var deletion SnapshotCommand
	if set.binding.State != RecoverySnapshotDeleted || !nodeHeldDecode(r.inventory.files[prefix+".deleted.json"].raw, &deletion) ||
		deletion.IssuedAt.Before(record.Manifest.CreatedAt) {
		return zero, errors.New("missing or out-of-order deletion")
	}
	// Equal times are possible on the same filesystem tick. Timestamps
	// alone never prove a step: the inventory requires all canonical bytes,
	// including identical intent/ready and delete/deleted pairs.
	var last unix.Timespec
	var records [5]DeletedSnapshotRecord
	for i, suffix := range [...]string{".intent.json", "/seals.json", ".ready.json", ".delete.json", ".deleted.json"} {
		n := r.inventory.files[prefix+suffix].node
		records[i] = DeletedSnapshotRecord{Path: n.Path, SHA256: n.ContentSHA256, Identity: n.Identity}
		mt := r.stats[prefix+suffix].Mtim
		if mt.Sec < last.Sec || mt.Sec == last.Sec && mt.Nsec < last.Nsec {
			return zero, errors.New("reordered snapshot records")
		}
		last = mt
	}
	// The source and its two clones coexisted. Do not equate historical
	// device numbers with the current mount's (they can change on reboot).
	seen := map[uint64]bool{}
	for _, disk := range []retainedDiskSeal{record.Root, record.Data, pair.Root, pair.Data} {
		if disk.Device == 0 || disk.Device != record.Root.Device || seen[disk.Inode] {
			return zero, errors.New("inconsistent source and clone identities")
		}
		seen[disk.Inode] = true
	}
	if err := r.source(record); err != nil {
		return zero, err
	}
	return DeletedSnapshotEvidence{Records: records, Binding: set.binding, Capture: record.Command, Delete: deletion, Root: record.Manifest.Root, Data: record.Manifest.Data}, nil
}

// A retired route can only belong to a non-owner operation. During route
// retirement both names may be present, but only with identical bytes.
func (r *deletedSnapshotReader) sourceRoute(c SnapshotCommand) (fleetEntry, error) {
	var route fleetEntry
	id, owner := c.SourceStartOperationID, c.DiskOwnerOperationID
	live, err := r.record("fleet/" + id + ".json")
	retired, retiredErr := r.record("fleet/" + owner + "/" + FleetRetiredRouteFamily + "/" + id + ".json")
	if err != nil && !errors.Is(err, unix.ENOENT) || retiredErr != nil && !errors.Is(retiredErr, unix.ENOENT) {
		return route, errors.New("unreadable snapshot source route")
	}
	if retired != nil {
		if owner == id || live != nil && !bytes.Equal(live, retired) {
			return route, errors.New("conflicting snapshot source routes")
		}
		live = retired
	}
	if !nodeHeldDecode(live, &route) || route.Version != 1 || route.Owner != owner || route.OperationID != id || route.CommandSHA256 != c.SourceStartCommandSHA256 ||
		!digestPattern.MatchString(route.ProfileSHA256) || !sameRuntimeProfile(route.RuntimeProfile, c.RuntimeProfile) || route.RuntimeProfileSHA256 != c.RuntimeProfileSHA256 {
		return route, errors.New("missing or conflicting snapshot source route")
	}
	restore := route.RestoreManifestSHA256
	if id != owner {
		var original fleetEntry
		raw, err := r.record("fleet/" + owner + ".json")
		if err != nil || !nodeHeldDecode(raw, &original) || original.Version != 1 || original.Owner != owner || original.OperationID != owner ||
			!digestPattern.MatchString(original.CommandSHA256) || original.ProfileSHA256 != route.ProfileSHA256 ||
			original.RuntimeUID != route.RuntimeUID || original.RuntimeGID != route.RuntimeGID || original.NetworkMode != route.NetworkMode ||
			!sameRuntimeProfile(original.RuntimeProfile, route.RuntimeProfile) || original.RuntimeProfileSHA256 != route.RuntimeProfileSHA256 {
			return route, errors.New("missing or conflicting disk owner route")
		}
		if r.requireLocalForks && restore != "" {
			return route, errors.New("successor route claims a restore")
		}
		restore = original.RestoreManifestSHA256
	}
	// restores already bound every local reference to its original route
	// and both markers. An owner declaring a restore cannot be a lineage
	// root just because its reference was omitted from the journal.
	if r.requireLocalForks && restore != "" && r.inventory.files[snapshotRestoreDirectory+"/"+owner+".json"] == nil {
		return route, errors.New("missing local restore reference for snapshot source")
	}
	return route, nil
}

func (r *deletedSnapshotReader) source(record snapshotRecord) error {
	c := record.Command
	id := c.SourceStartOperationID
	base := "fleet/" + c.DiskOwnerOperationID + "/"
	route, err := r.sourceRoute(c)
	if err != nil {
		return err
	}
	var p PersistentOwnership
	raw, err := r.record(base + "persistent-ownership/" + id + ".prepared.json")
	if err != nil || len(raw) > ownershipLimit || !nodeHeldDecode(raw, &p) || p.Validate() != nil ||
		p.OperationID != id || p.CommandSHA256 != route.CommandSHA256 || p.NetworkMode != route.NetworkMode ||
		p.RuntimeUID != route.RuntimeUID || p.RuntimeGID != route.RuntimeGID || p.RuntimeProfileSHA256 != effectiveRuntimeProfile(c.RuntimeProfile).SHA256() ||
		p.RootDisk != (ObjectIdentity{record.Root.Device, record.Root.Inode}) || p.DataDisk != (ObjectIdentity{record.Data.Device, record.Data.Inode}) ||
		p.RootSize != record.Root.Bytes || p.DataSize != record.Data.Bytes {
		return errors.New("snapshot disks do not match prepared ownership")
	}
	// Only a resume can have a checkpoint stop. A malformed record cannot
	// select the other journal as a fallback.
	stop, err := r.record(base + persistentJournalName + "/" + id + ".stopped.json")
	resumed, resumeErr := r.record(base + checkpointJournalName + "/" + id + ".checkpoint-stopped.json")
	switch {
	case err == nil && errors.Is(resumeErr, unix.ENOENT):
	case id != c.DiskOwnerOperationID && resumeErr == nil && errors.Is(err, unix.ENOENT):
		stop = resumed
	default:
		return errors.New("missing or conflicting snapshot source stop")
	}
	var st PersistentStatus
	if !nodeHeldDecode(stop, &st) ||
		!st.ValidObservation() || st.State != "stopped" || st.OperationID != id || st.CommandSHA256 != route.CommandSHA256 ||
		st.ProfileSHA256 != p.ProfileSHA256 || st.NetworkMode != route.NetworkMode || st.Evidence.RuntimeUID != p.RuntimeUID ||
		!sameRuntimeProfile(st.RuntimeProfile, c.RuntimeProfile) || st.StoppedAt.After(record.Manifest.CreatedAt) ||
		st.Shutdown == nil || st.Shutdown.Outcome != "guest_shutdown_observed" || st.Shutdown.StopOperationID != c.StopOperationID ||
		ShutdownEvidenceSHA256(*st.Shutdown) != c.ShutdownEvidenceSHA256 || st.Shutdown.RootFilesystem == nil || st.Shutdown.DataFilesystem == nil ||
		st.Shutdown.RootFilesystem.FilesystemBytes != p.RootSize || st.Shutdown.DataFilesystem.FilesystemBytes != p.DataSize {
		return errors.New("missing or conflicting snapshot source stop")
	}
	return nil
}

// The root restore reference persists after the clone. As in
// snapshotRestoreReferencesAbsent, a matching prepared marker releases it.
// Also bind the owner's original marker and route to that same manifest.
func (r *deletedSnapshotReader) restores(sets map[string]*inventorySnapshotSet, forks *[]SnapshotRestoreSpec) error {
	for name, f := range r.inventory.files {
		if !strings.HasPrefix(name, snapshotRestoreDirectory+"/") {
			continue
		}
		id, ok := restoreReferenceOwner(name)
		raw := f.raw
		var ref snapshotRestoreRecord
		if !ok || !nodeHeldDecode(raw, &ref) || !ref.valid() || ref.Spec.OperationID != id {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalRestoreRecord, Path: name}
		}
		set := sets[ref.Spec.SnapshotID]
		var route fleetEntry
		b, err := r.record("fleet/" + id + ".json")
		if set == nil || ref.Spec.ManifestSHA256 != set.binding.ManifestSHA256 || err != nil || !nodeHeldDecode(b, &route) || route.Version != 1 ||
			route.Owner != id || route.OperationID != id || route.CommandSHA256 != ref.Spec.CommandSHA256 || route.RestoreManifestSHA256 != ref.Spec.ManifestSHA256 ||
			route.NetworkMode != ref.Spec.NetworkMode || !sameRuntimeProfile(route.RuntimeProfile, ref.Spec.RuntimeProfile) ||
			!validRuntimeProfile(route.RuntimeProfile, route.RuntimeProfileSHA256) || !digestPattern.MatchString(route.ProfileSHA256) ||
			route.RuntimeUID == 0 || route.RuntimeGID == 0 {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalRestoreRecord, Path: name}
		}
		for _, marker := range []string{restoreMarkerName, restorePreparedMarkerName} {
			n := "fleet/" + id + "/" + marker
			b, err := r.record(n)
			if err != nil || !bytes.Equal(b, raw) {
				return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedRestore, Path: n}
			}
		}
		if forks != nil {
			*forks = append(*forks, ref.Spec)
		}
	}
	return nil
}
