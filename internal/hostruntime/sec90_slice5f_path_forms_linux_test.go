//go:build linux

package hostruntime

// SEC-90 slice 5f: the base's path forms of the fleet's route read, route
// write and owner workspace creation (entries, writeRoute, manager and the
// fleet directory open they used, StartProfile, RestartProfile and lookup), and of the
// snapshot restore and its readers (RestoreSnapshot with its launch given,
// readRestore, restorePrepared, the reference proof, the boot source, the
// clone and the restored pair's check), copied from the slice's first commit
// (the durable hook on the owner workspace's and the reference journal's
// mkdir). The slice's tests run each operation and its path form on
// identical fixtures and compare their answers, trees and durable traces.
// readRestore, restorePrepared and verifyRestoredPair keep their names: the
// older tests call them as the path forms.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"github.com/shapehost/shapebox/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

var _ = firecracker.BootSource{}
var _ runtimeprofile.Shape

func (f *PersistentFleet) sec90PathEntries() (map[string]fleetEntry, error) {
	result := map[string]fleetEntry{}
	// NewPersistentFleet checked the fleet directory and its workspace once
	// (trusted). Refuse either one replaced since by a symlink or another
	// object (SEC-85): the fleet directory is opened by descriptor beneath the
	// pinned workspace, both are checked on their descriptors, and the records
	// are listed, read and made durable relative to it (SEC-86).
	dir, e := sec90PathOpenFleetJournal(f.dir)
	if e != nil {
		return nil, ErrRecoveryRequired
	}
	defer dir.Close()
	files, e := dir.ReadDir(-1)
	if e != nil || len(files) > 2048 {
		return nil, ErrRecoveryRequired
	}
	slices.SortFunc(files, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, file := range files {
		if file.IsDir() {
			if !operationPattern.MatchString(file.Name()) {
				return nil, ErrRecoveryRequired
			}
			continue
		}
		name := file.Name()
		if len(name) != 37 || name[32:] != ".json" {
			return nil, ErrRecoveryRequired
		}
		raw, e := readJournalAt(dir, name, true)
		var v fleetEntry
		if e != nil || decode(raw, &v) != nil || !f.validRouteRecord(v, name[:32]) {
			return nil, ErrRecoveryRequired
		}
		result[v.OperationID] = v
	}
	// One directory barrier for every record read above (see scanJournal).
	if len(result) > 0 {
		if e := syncJournalDir(dir); e != nil {
			return nil, e
		}
	}
	for _, file := range files {
		if file.IsDir() {
			owner, ok := result[file.Name()]
			if !ok || owner.Owner != file.Name() {
				return nil, ErrRecoveryRequired
			}
		}
	}
	uids := map[uint32]string{}
	for _, v := range result {
		owner, ok := result[v.Owner]
		if !ok || owner.Owner != v.Owner || owner.NetworkMode != v.NetworkMode || !sameRuntimeProfile(owner.RuntimeProfile, v.RuntimeProfile) || owner.RuntimeUID != v.RuntimeUID || owner.RuntimeGID != v.RuntimeGID {
			return nil, ErrRecoveryRequired
		}
		if other, ok := uids[v.RuntimeUID]; ok && other != v.Owner {
			return nil, ErrRecoveryRequired
		}
		uids[v.RuntimeUID] = v.Owner
	}
	return result, nil
}

func (f *PersistentFleet) sec90PathWriteRoute(id string, v fleetEntry) error {
	dir, e := sec90PathOpenFleetJournal(f.dir)
	if e != nil {
		return ErrRecoveryRequired
	}
	defer dir.Close()
	return writeExclusiveAt(dir, id+".json", v)
}

func (f *PersistentFleet) sec90PathManager(v fleetEntry) (*PersistentManager, error) {
	if m := f.managers[v.Owner]; m != nil {
		if !sameRuntimeProfile(m.p.RuntimeProfile, v.RuntimeProfile) || m.p.RuntimeProfileSHA256 != v.RuntimeProfileSHA256 {
			return nil, ErrRecoveryRequired
		}
		return m, nil
	}
	p := f.p
	p.RuntimeProfile = cloneRuntimeProfile(v.RuntimeProfile)
	p.RuntimeProfileSHA256 = v.RuntimeProfileSHA256
	p.Workspace = filepath.Join(f.dir, v.Owner)
	p.UID = v.RuntimeUID
	p.GID = v.RuntimeGID
	p.PersistentNetworkMode = v.NetworkMode
	p.networkWorkspace = f.p.Workspace
	if e := durableNamespace("mkdir", "owner-workspace", func() error { return os.Mkdir(p.Workspace, 0700) }); e != nil && !os.IsExist(e) {
		return nil, e
	}
	if e := syncDir(f.dir); e != nil {
		return nil, e
	}
	// The manager's profile check of its workspace, by path, as
	// NewPersistentManager's validateProfile made it (slice 5g:
	// sec90_slice5g_path_forms_linux_test.go); newFleetManager makes it
	// before fleetManagerHook too.
	m, e := newFleetManager(f.ctx, p, profileWorkspace)
	if e != nil {
		return nil, e
	}
	f.managers[v.Owner] = m
	return m, nil
}

func sec90PathOpenFleetJournal(fleet string) (*os.File, error) {
	root, e := openJournalRoot(filepath.Dir(fleet))
	if e != nil {
		return nil, e
	}
	defer root.Close()
	dir, e := openJournalBeneath(root, filepath.Base(fleet))
	if e != nil {
		return nil, e
	}
	for _, f := range []*os.File{root, dir} {
		st, e := journalStat(f)
		if e == nil && (st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o022 != 0 || st.Uid != uint32(os.Geteuid())) {
			e = ErrRecoveryRequired
		}
		if e != nil {
			dir.Close()
			return nil, e
		}
	}
	return dir, nil
}

func (f *PersistentFleet) sec90PathStartProfile(ctx context.Context, id, hash, mode string, shape *runtimeprofile.Shape) (PersistentStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var zero PersistentStatus
	mode = fleetMode(mode)
	if f.closed || (shape != nil && !shape.Valid()) || !operationPattern.MatchString(id) || !digestPattern.MatchString(hash) || (mode != "isolated_no_nic" && mode != "restricted_ipv4_egress") || mode == "restricted_ipv4_egress" && !f.p.RestrictedNetwork {
		return zero, ErrInvalid
	}
	entries, e := f.sec90PathEntries()
	if e != nil {
		return zero, e
	}
	v, exists := entries[id]
	if !exists {
		// W1 (docs/fleet-route-retention.md §3.3): a retired id is never new.
		if e = f.refuseRetiredRouteReuse(entries, id); e != nil {
			return zero, e
		}
	}
	uid := f.limits.UIDBase
	for _, r := range entries {
		if r.RuntimeUID >= uid {
			uid = r.RuntimeUID + 1
		}
	}
	if exists {
		uid = v.RuntimeUID
	}
	if uid >= f.limits.UIDBase+1024 {
		return zero, ErrRecoveryRequired
	}
	want := fleetEntry{RuntimeProfile: cloneRuntimeProfile(shape), RuntimeProfileSHA256: profileRuntimeHash(shape), RuntimeUID: uid, RuntimeGID: f.limits.GIDBase + (uid - f.limits.UIDBase), Version: 1, Owner: id, OperationID: id, CommandSHA256: hash, NetworkMode: mode, ProfileSHA256: profileHash(f.p)}
	if exists && !sameFleetEntry(v, want) {
		return zero, ErrProfileConflict
	}
	if exists {
		m, e := f.sec90PathManager(v)
		if e != nil {
			return zero, e
		}
		s, e := m.Inspect(ctx, id)
		if e == nil {
			return s, nil
		}
		if !errors.Is(e, ErrNotFound) {
			return zero, e
		}
	}
	if !f.p.supportsRuntimeProfile(shape) {
		return zero, ErrProfileConflict
	}
	if e = f.acquireRuntime(); e != nil {
		return zero, e
	}
	defer f.sec90PathReleaseIdle()
	if e = f.admission(entries, id, !exists, shape); e != nil {
		return zero, e
	}
	if !exists {
		if e = f.rootHistoryAdmission(); e != nil {
			return zero, e
		}
		v = want
		if e = f.sec90PathWriteRoute(id, v); e != nil {
			return zero, e
		}
	}
	m, e := f.sec90PathManager(v)
	if e != nil {
		return zero, e
	}
	return m.Start(ctx, id, hash)
}

func (f *PersistentFleet) sec90PathRestartProfile(ctx context.Context, s RestartSpec, mode string, shape *runtimeprofile.Shape) (PersistentStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var zero PersistentStatus
	mode = fleetMode(mode)
	if f.closed || (shape != nil && !shape.Valid()) || !s.valid() {
		return zero, ErrInvalid
	}
	entries, e := f.sec90PathEntries()
	if e != nil {
		return zero, e
	}
	previous, ok := entries[s.PreviousOperationID]
	if !ok || previous.Owner != s.DiskOwnerOperationID || previous.CommandSHA256 != s.PreviousCommandSHA256 || previous.NetworkMode != mode || !sameRuntimeProfile(previous.RuntimeProfile, shape) {
		return zero, ErrProfileConflict
	}
	checkpointManager, err := f.sec90PathManager(previous)
	if err != nil {
		return zero, err
	}
	if err = checkpointLifecycleFence(checkpointManager.p.Workspace); err != nil {
		return zero, err
	}
	if err = checkColdOrigin(ctx, checkpointManager.p.Workspace, profileHash(checkpointManager.p), s.ColdOrigin); err != nil {
		return zero, err
	}
	want := fleetEntry{RuntimeProfile: cloneRuntimeProfile(shape), RuntimeProfileSHA256: profileRuntimeHash(shape), RuntimeUID: previous.RuntimeUID, RuntimeGID: previous.RuntimeGID, Version: 1, Owner: previous.Owner, OperationID: s.OperationID, CommandSHA256: s.CommandSHA256, NetworkMode: mode, ProfileSHA256: profileHash(f.p)}
	existing, exists := entries[s.OperationID]
	if exists && !sameFleetEntry(existing, want) {
		return zero, ErrProfileConflict
	}
	m, e := f.sec90PathManager(previous)
	if e != nil {
		return zero, e
	}
	if !exists {
		// W2: a retired copy of this exact restart is replayed from the
		// owner's records, never routed again.
		retired, e := f.retiredRouteReplay(entries, previous.Owner, want)
		if e != nil {
			return zero, e
		}
		if retired {
			if _, e = m.Inspect(ctx, s.OperationID); e != nil {
				if errors.Is(e, ErrNotFound) {
					return zero, ErrRecoveryRequired
				}
				return zero, e
			}
			return m.Restart(ctx, s)
		}
	}
	if exists {
		_, e := m.Inspect(ctx, s.OperationID)
		if e == nil {
			return m.Restart(ctx, s)
		}
		if !errors.Is(e, ErrNotFound) {
			return zero, e
		}
	}
	if !f.p.supportsRuntimeProfile(shape) {
		return zero, ErrProfileConflict
	}
	if e = f.acquireRuntime(); e != nil {
		return zero, e
	}
	defer f.sec90PathReleaseIdle()
	if e = f.admission(entries, previous.Owner, false, shape); e != nil {
		return zero, e
	}
	if !exists {
		if e = f.rootHistoryAdmission(); e != nil {
			return zero, e
		}
		if e = f.sec90PathWriteRoute(s.OperationID, want); e != nil {
			return zero, e
		}
	}
	return m.Restart(ctx, s)
}

func (f *PersistentFleet) sec90PathLookup(id string) (*PersistentManager, fleetEntry, error) {
	var zero fleetEntry
	if !operationPattern.MatchString(id) {
		return nil, zero, ErrInvalid
	}
	entries, e := f.sec90PathEntries()
	if e != nil {
		return nil, zero, e
	}
	v, ok := entries[id]
	if !ok {
		return nil, zero, ErrNotFound
	}
	m, e := f.sec90PathManager(v)
	return m, v, e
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
func sec90PathPersistentBootSource(p Profile) (firecracker.BootSource, error) {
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
func sec90PathSnapshotRestoreReferencesAbsent(workspace, id string) error {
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
func (f *PersistentFleet) sec90PathRestoreSnapshot(ctx context.Context, s SnapshotRestoreSpec, start func(*PersistentManager) (PersistentStatus, error)) (PersistentStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PersistentStatus
	if f.closed || !s.Valid() || f.p.Initrd == nil || !f.p.supportsRuntimeProfile(s.RuntimeProfile) {
		return z, ErrInvalid
	}
	entries, e := f.sec90PathEntries()
	if e != nil {
		return z, e
	}
	v, exists := entries[s.OperationID]
	if exists {
		if v.Owner != s.OperationID || v.CommandSHA256 != s.CommandSHA256 || v.RestoreManifestSHA256 != s.ManifestSHA256 {
			return z, ErrProfileConflict
		}
		m, e := f.sec90PathManager(v)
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
			defer f.sec90PathReleaseIdle()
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
	defer f.sec90PathReleaseIdle()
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
		if e = f.sec90PathWriteRoute(s.OperationID, v); e != nil {
			return z, e
		}
	}
	m, e := f.sec90PathManager(v)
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
		e = sec90PathCloneSnapshotRestore(ctx, filepath.Join(f.p.Workspace, "paired-snapshots"), state.Intent, m.p, r)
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

func verifyRestoredPair(ctx context.Context, p Profile, r snapshotRestoreRecord) error {
	root, data, e := sealRetainedPair(ctx, p, r.Spec.OperationID)
	if e != nil {
		return e
	}
	if root.Bytes != r.Manifest.Root.Bytes || root.SHA256 != r.Manifest.Root.SHA256 || data.Bytes != r.Manifest.Data.Bytes || data.SHA256 != r.Manifest.Data.SHA256 {
		return ErrRecoveryRequired
	}
	return nil
}
func sec90PathCloneSnapshotRestore(ctx context.Context, dir string, source snapshotRecord, p Profile, r snapshotRestoreRecord) error {
	if e := verifySnapshotPair(ctx, dir, source); e != nil {
		return e
	}
	src, e := snapshotOpenDir(dir, source.Command.SnapshotID)
	if e != nil {
		return e
	}
	defer unix.Close(src)
	dest, e := makeRestartJail(p, r.Spec.OperationID)
	if e != nil {
		return e
	}
	defer unix.Close(dest)
	for i, n := range []string{"root.ext4", "data.ext4"} {
		if e = ctx.Err(); e != nil {
			return e
		}
		in, _, e := snapshotDisk(src, n)
		if e != nil {
			return e
		}
		fd, e := unix.Openat(dest, n, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if e == unix.EEXIST {
			in.Close()
			old, s, er := openRetainedDisk(dest, n, p.UID, p.RuntimeShape().DiskMiB<<20)
			if er == nil {
				s, er = hashRetained(ctx, old, s)
				old.Close()
			}
			want := r.Manifest.Root
			if i == 1 {
				want = r.Manifest.Data
			}
			if er != nil || s.Bytes != want.Bytes || s.SHA256 != want.SHA256 {
				return ErrRecoveryRequired
			}
			continue
		}
		if e != nil {
			in.Close()
			return e
		}
		out := os.NewFile(uintptr(fd), n)
		e = snapshotRestoreDiskClone(fd, int(in.Fd()))
		in.Close()
		if e == nil {
			e = out.Chown(int(p.UID), int(p.GID))
		}
		if e == nil {
			e = out.Sync()
		}
		out.Close()
		if e != nil {
			return e
		}
	}
	if e = unix.Fsync(dest); e != nil {
		return e
	}
	if e = verifyRestoredPair(ctx, p, r); e != nil {
		return e
	}
	return verifySnapshotPair(ctx, dir, source)
}
