package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"github.com/shapehost/shapebox/internal/vmm/firecracker"
	"os"
	"path/filepath"
)

type SnapshotRestoreSpec struct {
	SnapshotID     string                         `json:"snapshot_id"`
	ManifestSHA256 string                         `json:"manifest_sha256"`
	ProjectID      string                         `json:"project_id"`
	OperationID    string                         `json:"operation_id"`
	CommandSHA256  string                         `json:"command_sha256"`
	NetworkMode    string                         `json:"network_mode"`
	RuntimeProfile *runtimeprofile.Shape          `json:"runtime_profile,omitempty"`
	Identity       guestbootstrap.RestoreIdentity `json:"identity"`
}

func (s SnapshotRestoreSpec) Valid() bool {
	return operationPattern.MatchString(s.SnapshotID) && operationPattern.MatchString(s.OperationID) && digestPattern.MatchString(s.ManifestSHA256) && digestPattern.MatchString(s.CommandSHA256) && snapshotText(s.ProjectID) && (s.NetworkMode == "restricted_ipv4_egress" || s.NetworkMode == "isolated_no_nic") && (s.RuntimeProfile == nil || s.RuntimeProfile.Valid()) && s.Identity.Validate() == nil && s.Identity.SnapshotID == s.SnapshotID && s.Identity.OperationID == s.OperationID
}

type snapshotRestoreRecord struct {
	Spec     SnapshotRestoreSpec `json:"spec"`
	Manifest SnapshotManifest    `json:"manifest"`
}

func (r snapshotRestoreRecord) valid() bool {
	return r.Spec.Valid() && r.Manifest.Valid() && r.Spec.ManifestSHA256 == r.Manifest.SHA256() && r.Spec.ProjectID == r.Manifest.Command.ProjectID && r.Spec.SnapshotID == r.Manifest.Command.SnapshotID && sameRuntimeProfile(r.Spec.RuntimeProfile, r.Manifest.Command.RuntimeProfile)
}
func readRestore(workspace string) (snapshotRestoreRecord, error) {
	var r snapshotRestoreRecord
	raw, e := readJournalMode(filepath.Join(workspace, "restore.json"), true)
	if e != nil {
		return r, e
	}
	if decode(raw, &r) != nil || !r.valid() {
		return r, ErrRecoveryRequired
	}
	return r, nil
}
func persistentBootSource(p Profile) (firecracker.BootSource, error) {
	b, e := normalBootSource(p)
	if e != nil {
		return b, e
	}
	r, e := readRestore(p.Workspace)
	if os.IsNotExist(e) {
		return b, nil
	}
	if e != nil {
		return b, e
	}
	if p.Initrd == nil || r.Manifest.Command.InitrdSHA256 != p.Initrd.SHA256 {
		return b, ErrRecoveryRequired
	}
	args, e := r.Spec.Identity.KernelArgs()
	if e != nil {
		return b, e
	}
	b.BootArgs = bootPrefix(p) + " init=/init " + args
	return b, nil
}
func restorePrepared(ctx context.Context, p Profile, id, hash string) (bool, error) {
	r, e := readRestore(p.Workspace)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if r.Spec.OperationID != id || r.Spec.CommandSHA256 != hash {
		return false, ErrProfileConflict
	}
	raw, e := readJournalMode(filepath.Join(p.Workspace, "restore-prepared.json"), true)
	if e != nil || !snapshotEqual(raw, r) {
		return false, ErrRecoveryRequired
	}
	return true, verifyRestoredPair(ctx, p, r)
}
func snapshotRestoreReferencesAbsent(workspace, id string) error {
	dir := filepath.Join(workspace, "snapshot-restores")
	fs, e := os.ReadDir(dir)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || len(fs) > 2048 {
		return ErrRecoveryRequired
	}
	for _, f := range fs {
		if f.IsDir() || len(f.Name()) != 37 || !operationPattern.MatchString(f.Name()[:32]) || f.Name()[32:] != ".json" {
			return ErrRecoveryRequired
		}
		raw, e := readJournalFile(filepath.Join(dir, f.Name()), true)
		var r snapshotRestoreRecord
		if e != nil || decode(raw, &r) != nil || !r.valid() || r.Spec.OperationID != f.Name()[:32] {
			return ErrRecoveryRequired
		}
		if r.Spec.SnapshotID != id {
			continue
		}
		prepared, e := readJournalMode(filepath.Join(workspace, "fleet", r.Spec.OperationID, "restore-prepared.json"), true)
		if e != nil || !snapshotEqual(prepared, r) {
			return ErrBusy
		}
	}
	// One directory barrier for every record read above (see scanJournal).
	return syncDir(dir)
}
func (f *PersistentFleet) RestoreSnapshot(ctx context.Context, s SnapshotRestoreSpec) (PersistentStatus, error) {
	return f.restoreSnapshot(ctx, s, func(m *PersistentManager) (PersistentStatus, error) { return m.Start(ctx, s.OperationID, s.CommandSHA256) })
}

// restoreSnapshot is RestoreSnapshot with the owner's launch, which follows
// the restore's records, given as start: package tests stop there (the
// launch needs a real runtime).
func (f *PersistentFleet) restoreSnapshot(ctx context.Context, s SnapshotRestoreSpec, start func(*PersistentManager) (PersistentStatus, error)) (PersistentStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PersistentStatus
	if f.closed || !s.Valid() || f.p.Initrd == nil || !f.p.supportsRuntimeProfile(s.RuntimeProfile) {
		return z, ErrInvalid
	}
	entries, e := f.entries()
	if e != nil {
		return z, e
	}
	v, exists := entries[s.OperationID]
	if exists {
		if v.Owner != s.OperationID || v.CommandSHA256 != s.CommandSHA256 || v.RestoreManifestSHA256 != s.ManifestSHA256 {
			return z, ErrProfileConflict
		}
		m, e := f.manager(v)
		if e != nil {
			return z, e
		}
		r, e := readRestore(m.p.Workspace)
		if e != nil || snapshotHash(r.Spec) != snapshotHash(s) {
			return z, ErrProfileConflict
		}
		status, e := m.Inspect(ctx, s.OperationID)
		if e == nil {
			return status, nil
		}
		if !errors.Is(e, ErrNotFound) {
			return z, e
		}
		prepared, readErr := readJournalMode(filepath.Join(m.p.Workspace, "restore-prepared.json"), true)
		if readErr == nil {
			if !snapshotEqual(prepared, r) {
				return z, ErrRecoveryRequired
			}
			if e = verifyRestoredPair(ctx, m.p, r); e != nil {
				return z, e
			}
			if e = f.acquireRuntime(); e != nil {
				return z, e
			}
			defer f.releaseIdle()
			if e = f.admission(entries, s.OperationID, false, s.RuntimeProfile); e != nil {
				return z, e
			}
			return start(m)
		}
		if !os.IsNotExist(readErr) {
			return z, readErr
		}
	}
	states, e := readSnapshots(filepath.Join(f.p.Workspace, "paired-snapshots"))
	if e != nil {
		return z, e
	}
	state, ok := states[s.SnapshotID]
	if !ok || !state.Ready || state.Delete != nil || state.Deleted {
		return z, ErrNotFound
	}
	manifest := state.Intent.Manifest
	if manifest.SHA256() != s.ManifestSHA256 || manifest.Command.ProjectID != s.ProjectID || manifest.Command.InitrdSHA256 != profileInitrdHash(f.p) || manifest.Command.KernelSHA256 != f.p.Kernel.SHA256 || manifest.Command.RootFSSHA256 != f.p.RootFS.SHA256 || manifest.Command.DataDiskSHA256 != f.p.DataDisk.SHA256 || !sameRuntimeProfile(s.RuntimeProfile, manifest.Command.RuntimeProfile) {
		return z, ErrProfileConflict
	}
	if e = f.acquireRuntime(); e != nil {
		return z, e
	}
	defer f.releaseIdle()
	if e = f.admission(entries, s.OperationID, !exists, s.RuntimeProfile); e != nil {
		return z, e
	}
	if !exists {
		uid := f.limits.UIDBase
		for _, entry := range entries {
			if entry.RuntimeUID >= uid {
				uid = entry.RuntimeUID + 1
			}
		}
		if uid >= f.limits.UIDBase+1024 {
			return z, ErrBusy
		}
		// W7 (docs/fleet-route-retention.md §3.3, §7).
		if e = f.refuseRetiredRouteReuse(entries, s.OperationID); e != nil {
			return z, e
		}
		if e = f.rootHistoryAdmission(); e != nil {
			return z, e
		}
		v = fleetEntry{Version: 1, Owner: s.OperationID, OperationID: s.OperationID, CommandSHA256: s.CommandSHA256, ProfileSHA256: profileHash(f.p), RuntimeUID: uid, RuntimeGID: f.limits.GIDBase + uid - f.limits.UIDBase, NetworkMode: s.NetworkMode, RuntimeProfile: cloneRuntimeProfile(s.RuntimeProfile), RuntimeProfileSHA256: profileRuntimeHash(s.RuntimeProfile), RestoreManifestSHA256: s.ManifestSHA256}
		if e = f.writeRoute(s.OperationID, v); e != nil {
			return z, e
		}
	}
	m, e := f.manager(v)
	if e != nil {
		return z, e
	}
	r := snapshotRestoreRecord{Spec: s, Manifest: manifest}
	refs := filepath.Join(f.p.Workspace, "snapshot-restores")
	if e = durableNamespace("mkdir", "snapshot-restores-dir", func() error { return os.Mkdir(refs, 0700) }); e != nil && !os.IsExist(e) {
		return z, e
	}
	if e = trusted(refs, true); e != nil {
		return z, e
	}
	if e = syncDir(f.p.Workspace); e != nil {
		return z, e
	}
	if e = snapshotWrite(refs, s.OperationID+".json", r); e != nil {
		return z, e
	}
	m.mu.Lock()
	lock, e := persistentProfileLock(m.p)
	if e != nil {
		m.mu.Unlock()
		return z, e
	}
	e = snapshotWrite(m.p.Workspace, "restore.json", r)
	if e == nil {
		e = cloneSnapshotRestore(ctx, filepath.Join(f.p.Workspace, "paired-snapshots"), state.Intent, m.p, r)
	}
	if e == nil {
		e = snapshotWrite(m.p.Workspace, "restore-prepared.json", r)
	}
	lock.Close()
	m.mu.Unlock()
	if e != nil {
		return z, e
	}
	return start(m)
}
