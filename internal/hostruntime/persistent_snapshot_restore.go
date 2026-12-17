package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"github.com/shapehost/shapebox/internal/vmm/firecracker"
	"os"
	"path/filepath"
	"slices"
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

// persistentBootSource reads the restore record below a pin of the
// workspace (SEC-90 slice 5f): a missing workspace or record is a normal
// boot, as before.
func persistentBootSource(p Profile) (firecracker.BootSource, error) {
	b, e := normalBootSource(p)
	if e != nil {
		return b, e
	}
	ws, e := pinPublicationRoot(p.Workspace)
	if os.IsNotExist(e) {
		return b, nil
	}
	if e != nil {
		return b, e
	}
	r, e := readRestoreAt(ws)
	ws.Close()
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

// restorePreparedAt is Start's check of a prepared restore, its records and
// its pair read below the workspace ws the caller locked and pinned (SEC-90
// slice 5f).
func restorePreparedAt(ctx context.Context, ws *os.File, p Profile, id, hash string) (bool, error) {
	r, e := readRestoreAt(ws)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if r.Spec.OperationID != id || r.Spec.CommandSHA256 != hash {
		return false, ErrProfileConflict
	}
	raw, e := readJournalModeAt(ws, restorePreparedMarkerName, true)
	if e != nil || !snapshotEqual(raw, r) {
		return false, ErrRecoveryRequired
	}
	return true, verifyRestoredPairAt(ctx, ws, p, r)
}

// snapshotRestoreReferencesAbsent is the snapshot deletion's proof that no
// restore still clones the snapshot id: the reference journal and each
// referencing owner's prepared record are read below one pin of the network
// workspace (SEC-90 slice 5f). The journal is listed (at most 2048 entries,
// refused before any record is read) and read in name order, as before.
func snapshotRestoreReferencesAbsent(workspace, id string) error {
	network, e := pinPublicationRoot(workspace)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return ErrRecoveryRequired
	}
	defer network.Close()
	dir, e := openPublicationDir(network, snapshotRestoreDirectory)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return ErrRecoveryRequired
	}
	defer dir.Close()
	names, e := listJournalAt(dir, 2049)
	if e != nil || len(names) > 2048 {
		return ErrRecoveryRequired
	}
	slices.Sort(names)
	for _, name := range names {
		if len(name) != 37 || !operationPattern.MatchString(name[:32]) || name[32:] != ".json" {
			return ErrRecoveryRequired
		}
		raw, e := readJournalAt(dir, name, true)
		var r snapshotRestoreRecord
		if e != nil || decode(raw, &r) != nil || !r.valid() || r.Spec.OperationID != name[:32] {
			return ErrRecoveryRequired
		}
		if r.Spec.SnapshotID != id {
			continue
		}
		if !snapshotRestorePreparedAt(network, r) {
			return ErrBusy
		}
	}
	// One directory barrier for every record read above (see scanJournal).
	return syncJournalDir(dir)
}

// snapshotRestorePreparedAt reports whether the owner of the restore r holds
// its prepared record (fleet/<owner>/restore-prepared.json, equal to r),
// read below the pinned network workspace.
func snapshotRestorePreparedAt(network *os.File, r snapshotRestoreRecord) bool {
	fleet, e := openPublicationDir(network, "fleet")
	if e != nil {
		return false
	}
	defer fleet.Close()
	ws, e := openPublicationDir(fleet, r.Spec.OperationID)
	if e != nil {
		return false
	}
	defer ws.Close()
	prepared, e := readJournalModeAt(ws, restorePreparedMarkerName, true)
	return e == nil && snapshotEqual(prepared, r)
}
func (f *PersistentFleet) RestoreSnapshot(ctx context.Context, s SnapshotRestoreSpec) (PersistentStatus, error) {
	return f.restoreSnapshot(ctx, s, func(m *PersistentManager) (PersistentStatus, error) {
		return m.Start(ctx, s.OperationID, s.CommandSHA256)
	})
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
	// The caller may have disconnected while waiting for the fleet lock.
	// Even replay can mutate the journal before admission by repairing a route.
	if err := ctx.Err(); err != nil {
		return z, err
	}
	// SEC-90 slice 5f: the routes, the route, the owner workspace, the
	// reference journal and the owner's records are read and written below
	// one pin of the network workspace (the fleet's route read refused any
	// failure to reach the fleet directory).
	network, e := pinPublicationRoot(f.p.Workspace)
	if e != nil {
		return z, ErrRecoveryRequired
	}
	defer network.Close()
	fleet, e := f.openFleetAt(network)
	if e != nil {
		return z, e
	}
	defer fleet.Close()
	// SNP-58: a restore that died between its route's create and its
	// write left the route torn, which every route read refuses; only this
	// operation's replay removes it, and only before the restore wrote
	// anything else.
	if e = snapshotRestoreTornRouteAt(ctx, network, fleet, s.OperationID); e != nil {
		return z, e
	}
	entries, e := f.entriesAt(fleet)
	if e != nil {
		return z, e
	}
	var ws *os.File
	defer func() {
		if ws != nil {
			ws.Close()
		}
	}()
	v, exists := entries[s.OperationID]
	if exists {
		if v.Owner != s.OperationID || v.CommandSHA256 != s.CommandSHA256 || v.RestoreManifestSHA256 != s.ManifestSHA256 {
			return z, ErrProfileConflict
		}
		// SNP-58: the route must be the one this spec publishes (its
		// network mode and runtime profile too), so a replay that rolls
		// forward before restore.json binds the spec rolls this spec's
		// route forward.
		if !sameFleetEntry(v, snapshotRestoreRoute(f.p, s, v.RuntimeUID, v.RuntimeGID)) {
			return z, ErrProfileConflict
		}
		m, e := f.managerWithNetworkAt(network, fleet, v, !exists)
		if e != nil {
			return z, e
		}
		// The owner's restore record, read below the fleet directory: an
		// owner workspace that cannot be opened holds none.
		owner, e := openPublicationDir(fleet, s.OperationID)
		if e != nil {
			return z, ErrProfileConflict
		}
		ws = owner
		raw, e := readJournalModeAt(ws, restoreMarkerName, true)
		if os.IsNotExist(e) || (e == nil && len(raw) == 0) {
			// SNP-58: the restore died after its route and before its
			// restore.json was written (absent, or torn by a death between
			// its create and its write): nothing was cloned and no launch
			// ran. The same restore rolls forward below (its route checked
			// above); the reference and restore.json writes refuse a spec
			// other than the one they hold. A workspace that holds anything
			// else, or that was missing while the reference exists, is not
			// that state and is refused, as before.
			if e = snapshotRestoreNotStartedAt(ws); e != nil {
				return z, e
			}
			if _, e = m.Inspect(ctx, s.OperationID); !errors.Is(e, ErrNotFound) {
				if e == nil {
					return z, ErrProfileConflict
				}
				return z, e
			}
		} else {
			if e != nil {
				return z, ErrProfileConflict
			}
			var r snapshotRestoreRecord
			if decode(raw, &r) != nil || !r.valid() || snapshotHash(r.Spec) != snapshotHash(s) {
				return z, ErrProfileConflict
			}
			status, e := m.Inspect(ctx, s.OperationID)
			if e == nil {
				return status, nil
			}
			if !errors.Is(e, ErrNotFound) {
				return z, e
			}
			prepared, readErr := readJournalModeAt(ws, restorePreparedMarkerName, true)
			// SNP-58: a restore-prepared.json torn by a death between its
			// create and its write rolls forward as a missing one: the
			// clone is verified again before it is rewritten.
			if readErr == nil && len(prepared) == 0 {
				readErr = os.ErrNotExist
			}
			if readErr == nil {
				if !snapshotEqual(prepared, r) {
					return z, ErrRecoveryRequired
				}
				if e = verifyRestoredPairAt(ctx, ws, m.p, r); e != nil {
					return z, e
				}
				if e = f.acquireRuntime(); e != nil {
					return z, e
				}
				defer f.releaseIdleAt(fleet)
				if e = f.admissionAt(fleet, entries, s.OperationID, false, s.RuntimeProfile); e != nil {
					return z, e
				}
				if e = ctx.Err(); e != nil {
					return z, e
				}
				return start(m)
			}
			if !os.IsNotExist(readErr) {
				return z, readErr
			}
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
	defer f.releaseIdleAt(fleet)
	if e = f.admissionAt(fleet, entries, s.OperationID, !exists, s.RuntimeProfile); e != nil {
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
		v = snapshotRestoreRoute(f.p, s, uid, f.limits.GIDBase+uid-f.limits.UIDBase)
	}
	// Recheck after admission and history reads, before reserving a new
	// route or advancing a previously interrupted restore.
	if e = ctx.Err(); e != nil {
		return z, e
	}
	if !exists {
		if e = f.writeRouteAt(fleet, s.OperationID, v); e != nil {
			return z, e
		}
	}
	m, e := f.managerWithNetworkAt(network, fleet, v, !exists)
	if e != nil {
		return z, e
	}
	r := snapshotRestoreRecord{Spec: s, Manifest: manifest}
	// The reference journal, created below the pinned network workspace and
	// checked as trusted checked it by path.
	refs, e := ensurePublicationTrustedDir(network, snapshotRestoreDirectory, "snapshot-restores-dir", nil)
	if e != nil {
		return z, e
	}
	defer refs.Close()
	if e = syncJournalDir(network); e != nil {
		return z, e
	}
	if e = snapshotRestoreWriteAt(refs, s.OperationID+".json", r); e != nil {
		return z, e
	}
	if ws == nil {
		owner, e := openPublicationDir(fleet, s.OperationID)
		if e != nil {
			return z, e
		}
		ws = owner
	}
	m.mu.Lock()
	lock, e := persistentProfileLockAt(ws, m.p)
	if e != nil {
		m.mu.Unlock()
		return z, e
	}
	e = snapshotRestoreWriteAt(ws, restoreMarkerName, r)
	if e == nil {
		e = cloneSnapshotRestore(ctx, filepath.Join(f.p.Workspace, "paired-snapshots"), state.Intent, ws, m.p, r)
	}
	if e == nil {
		e = snapshotRestoreWriteAt(ws, restorePreparedMarkerName, r)
	}
	lock.Close()
	m.mu.Unlock()
	if e != nil {
		return z, e
	}
	return start(m)
}

// snapshotRestoreRoute is the route a restore of s publishes, with the
// runtime identity uid and gid.
func snapshotRestoreRoute(p Profile, s SnapshotRestoreSpec, uid, gid uint32) fleetEntry {
	return fleetEntry{Version: 1, Owner: s.OperationID, OperationID: s.OperationID, CommandSHA256: s.CommandSHA256, ProfileSHA256: profileHash(p), RuntimeUID: uid, RuntimeGID: gid, NetworkMode: s.NetworkMode, RuntimeProfile: cloneRuntimeProfile(s.RuntimeProfile), RuntimeProfileSHA256: profileRuntimeHash(s.RuntimeProfile), RestoreManifestSHA256: s.ManifestSHA256}
}

// snapshotRestoreWriteAt is snapshotWriteAt for the restore's own records
// (SNP-58): a record of zero length, the state a death between its
// O_EXCL create and its write leaves (or a write the writer poisoned), holds
// no value any reader accepted, so it is unlinked, the directory fsynced,
// and the record written again. A record with content must be the same
// value, as before.
func snapshotRestoreWriteAt(dir *os.File, name string, v any) error {
	raw, e := readJournalModeAt(dir, name, true)
	if e == nil && len(raw) > 0 {
		if !snapshotEqual(raw, v) {
			return ErrProfileConflict
		}
		return nil
	}
	if e == nil {
		if e = snapshotRestoreUnlinkTornAt(dir, name); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	return writeExclusiveAt(dir, name, v)
}

// snapshotRestoreUnlinkTornAt unlinks the torn record name below dir and
// makes the removal durable before anything is written again.
func snapshotRestoreUnlinkTornAt(dir *os.File, name string) error {
	if e := durableNamespace("unlink", "torn:"+name, func() error { return unlinkJournalAt(dir, name) }); e != nil {
		return e
	}
	return syncJournalDir(dir)
}

// snapshotRestoreNotStartedAt is the proof that an owner with a route and
// no restore.json (or a torn one) is a restore that died before its
// restore.json (SNP-58): its workspace ws holds nothing but that torn
// record (no clone, no lifecycle journal), and, when the restore's reference
// exists, managerWithNetworkAt proved the workspace existed (the restore creates it,
// and fsyncs the fleet directory, before it writes the reference). Anything
// else, such as a restored owner whose workspace or restore.json was
// removed, is ErrProfileConflict, as the replay answered before.
func snapshotRestoreNotStartedAt(ws *os.File) error {
	names, e := listJournalAt(ws, 2)
	if e != nil {
		return ErrProfileConflict
	}
	for _, name := range names {
		if name != restoreMarkerName {
			return ErrProfileConflict
		}
	}
	return nil
}

// A reference is published only after the workspace is durable. Never
// recreate a missing workspace while that evidence survives.
func snapshotRestoreMayCreateAt(network *os.File, id string) error {
	refs, e := openPublicationDir(network, snapshotRestoreDirectory)
	if e == nil {
		_, e = lstatJournalAt(refs, id+".json")
		refs.Close()
	}
	if os.IsNotExist(e) {
		return nil
	}
	return ErrProfileConflict
}

// snapshotRestoreTornRouteAt removes the restore id's route when a death
// between its create and its write left it torn (a record of the current
// user, mode 0600, as the writer creates it, of zero length), and only
// while the restore wrote nothing after it: no owner workspace below the
// fleet directory and no reference below the network workspace (SNP-58).
// (0o170000 and 0o100000 are S_IFMT and S_IFREG, the same on Linux and
// Darwin.) Any other route, readable or not, is left to the route read; the check is
// an lstat, so a restore with no torn route performs no durable operation
// here.
func snapshotRestoreTornRouteAt(ctx context.Context, network, fleet *os.File, id string) error {
	st, e := lstatJournalAt(fleet, id+".json")
	if e != nil || st.Mode&0o170000 != 0o100000 || st.Mode&0o777 != 0o600 || st.Uid != uint32(os.Geteuid()) || st.Size != 0 {
		return nil
	}
	if _, e = lstatJournalAt(fleet, id); !os.IsNotExist(e) {
		return ErrRecoveryRequired
	}
	refs, e := openPublicationDir(network, snapshotRestoreDirectory)
	if e == nil {
		_, e = lstatJournalAt(refs, id+".json")
		refs.Close()
	}
	if !os.IsNotExist(e) {
		return ErrRecoveryRequired
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return snapshotRestoreUnlinkTornAt(fleet, id+".json")
}
