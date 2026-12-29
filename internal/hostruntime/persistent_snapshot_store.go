package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/telemetry"
)

type snapshotRecord struct {
	Command  SnapshotCommand  `json:"command"`
	Manifest SnapshotManifest `json:"manifest"`
	Root     retainedDiskSeal `json:"root"`
	Data     retainedDiskSeal `json:"data"`
}

func (r snapshotRecord) valid() bool {
	return r.Command.Valid() && r.Command.Action == "create" && r.Manifest.Valid() && r.Command.SHA256() == r.Manifest.Command.SHA256() && r.Root.Bytes == r.Manifest.Root.Bytes && r.Root.SHA256 == r.Manifest.Root.SHA256 && r.Data.Bytes == r.Manifest.Data.Bytes && r.Data.SHA256 == r.Manifest.Data.SHA256 && r.Root.Inode != 0 && r.Data.Inode != 0
}

type snapshotState struct {
	IntentSeen   bool
	DeleteIntent bool
	Intent       snapshotRecord
	Ready        bool
	Deleted      bool
	Delete       *SnapshotCommand
}

func snapshotDirectory(workspace string) (string, error) {
	dir := filepath.Join(workspace, snapshotArtifactDirectory)
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return "", e
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return "", ErrRecoveryRequired
	}
	return dir, syncDir(workspace)
}
func readSnapshots(path string) (map[string]snapshotState, error) {
	out := map[string]snapshotState{}
	if path != filepath.Clean(path) || filepath.Base(path) != snapshotArtifactDirectory {
		return nil, ErrRecoveryRequired
	}
	root, dir, e := openHistoryJournal(filepath.Dir(path), snapshotArtifactDirectory)
	if e != nil {
		return nil, e
	}
	if dir == nil {
		return out, nil
	}
	defer root.Close()
	defer dir.Close()
	names, e := listJournalAt(dir, 4097)
	if e != nil || len(names) > 4096 {
		return nil, ErrRecoveryRequired
	}
	slices.Sort(names)
	for _, n := range names {
		if operationPattern.MatchString(n) {
			st, err := lstatJournalAt(dir, n)
			if err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
				return nil, ErrRecoveryRequired
			}
			continue
		}
		if len(n) < 33 || !operationPattern.MatchString(n[:32]) {
			return nil, ErrRecoveryRequired
		}
		id := n[:32]
		suffix := n[32:]
		raw, e := readJournalAt(dir, n, true)
		if e != nil {
			return nil, e
		}
		s := out[id]
		switch suffix {
		case ".intent.json", ".ready.json":
			var r snapshotRecord
			if decode(raw, &r) != nil || !r.valid() || r.Command.SnapshotID != id {
				return nil, ErrRecoveryRequired
			}
			if s.Intent.Command.Version != 0 && snapshotHash(s.Intent) != snapshotHash(r) {
				return nil, ErrRecoveryRequired
			}
			s.Intent = r
			if suffix == ".intent.json" {
				s.IntentSeen = true
			}
			if suffix == ".ready.json" {
				s.Ready = true
			}
		case ".delete.json", ".deleted.json":
			var c SnapshotCommand
			if decode(raw, &c) != nil || !c.Valid() || c.Action != "delete" || c.SnapshotID != id {
				return nil, ErrRecoveryRequired
			}
			if s.Delete != nil && s.Delete.SHA256() != c.SHA256() {
				return nil, ErrRecoveryRequired
			}
			s.Delete = &c
			if suffix == ".delete.json" {
				s.DeleteIntent = true
			}
			if suffix == ".deleted.json" {
				s.Deleted = true
			}
		default:
			return nil, ErrRecoveryRequired
		}
		out[id] = s
	}
	// One directory barrier for every record read above (see scanJournal).
	if e := syncJournalDir(dir); e != nil {
		return nil, e
	}
	for id, s := range out {
		if !s.IntentSeen || s.Intent.Command.Version == 0 || s.Delete != nil && (!s.Ready || s.Delete.SnapshotManifestSHA256 != s.Intent.Manifest.SHA256() || s.Delete.ProjectID != s.Intent.Command.ProjectID) || s.Deleted && !s.DeleteIntent {
			return nil, ErrRecoveryRequired
		}
		if s.Ready && !s.Deleted {
			st, err := lstatJournalAt(dir, id)
			if err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
				return nil, ErrRecoveryRequired
			}
		}
	}
	for _, name := range names {
		if operationPattern.MatchString(name) {
			if _, ok := out[name]; !ok {
				return nil, ErrRecoveryRequired
			}
		}
	}
	return out, nil
}
func snapshotWrite(dir, name string, v any) error {
	raw, e := readJournalMode(filepath.Join(dir, name), true)
	if e == nil {
		if !snapshotEqual(raw, v) {
			return ErrProfileConflict
		}
		return nil
	}
	if !os.IsNotExist(e) {
		return e
	}
	return writeExclusive(dir, name, v)
}

// Decode before comparison so harmless JSON indentation is not identity.
func jsonRaw(raw []byte) any {
	var v any
	if decode(raw, &v) != nil {
		return nil
	}
	return v
}
func snapshotResult(c SnapshotCommand, m SnapshotManifest, state string) SnapshotResult {
	return SnapshotResult{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), SnapshotID: c.SnapshotID, State: state, Manifest: &m, ManifestSHA256: m.SHA256()}
}
func (f *PersistentFleet) snapshotUsage() (int64, bool, error) {
	states, e := readSnapshots(filepath.Join(f.p.Workspace, "paired-snapshots"))
	if e != nil {
		return 0, false, e
	}
	var bytes int64
	pending := false
	for _, s := range states {
		if !s.Deleted {
			bytes += s.Intent.Root.Bytes + s.Intent.Data.Bytes
		}
		pending = pending || !s.Ready && !s.Deleted
	}
	return (bytes + (1 << 20) - 1) >> 20, pending, nil
}
func (f *PersistentFleet) GetSnapshot(ctx context.Context, id string) (SnapshotManifest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || !operationPattern.MatchString(id) {
		return SnapshotManifest{}, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return SnapshotManifest{}, e
	}
	states, e := readSnapshots(filepath.Join(f.p.Workspace, "paired-snapshots"))
	if e != nil {
		return SnapshotManifest{}, e
	}
	s, ok := states[id]
	if !ok || !s.Ready || s.Deleted || s.Delete != nil {
		return SnapshotManifest{}, ErrNotFound
	}
	return s.Intent.Manifest, nil
}
func (f *PersistentFleet) Snapshot(ctx context.Context, c SnapshotCommand) (result SnapshotResult, err error) {
	// Register before acquiring locks so logging cannot delay their release.
	// Use the existing correlation fields only. Never log the command or the returned error.
	stage := "admission"
	defer func() {
		if err != nil && c.Action == "create" {
			telemetry.Event(ctx, "snapshot_capture_failed", "stage", stage)
		}
	}()
	f.mu.Lock()
	defer f.mu.Unlock()
	var zero SnapshotResult
	if f.closed || !c.Valid() {
		return zero, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return zero, e
	}
	stage = "journal"
	dir, e := snapshotDirectory(f.p.Workspace)
	if e != nil {
		return zero, e
	}
	states, e := readSnapshots(dir)
	if e != nil {
		return zero, e
	}
	s, exists := states[c.SnapshotID]
	if c.Action == "delete" {
		if !exists || !s.Ready || c.SnapshotManifestSHA256 != s.Intent.Manifest.SHA256() || !sameSnapshotSource(s.Intent.Command, c) {
			return zero, ErrProfileConflict
		}
		if s.Delete != nil && s.Delete.SHA256() != c.SHA256() {
			return zero, ErrProfileConflict
		}
		if s.Deleted {
			return snapshotResult(c, s.Intent.Manifest, "deleted"), nil
		}
		if e = snapshotExportReferencesAbsent(f.p.Workspace, c.SnapshotID); e != nil {
			return SnapshotResult{}, e
		}
		if e = snapshotRestoreReferencesAbsent(f.p.Workspace, c.SnapshotID); e != nil {
			return zero, e
		}
		if s.Delete == nil {
			if e = verifySnapshotPair(ctx, dir, s.Intent); e != nil {
				return zero, e
			}
		}
		if e = snapshotWrite(dir, c.SnapshotID+".delete.json", c.Canonical()); e != nil {
			return zero, e
		}
		if e = deleteSnapshotPair(ctx, dir, s.Intent); e != nil {
			return zero, e
		}
		if e = snapshotWrite(dir, c.SnapshotID+".deleted.json", c.Canonical()); e != nil {
			return zero, e
		}
		return snapshotResult(c, s.Intent.Manifest, "deleted"), nil
	}
	stage = "replay"
	if exists {
		if s.Intent.Command.SHA256() != c.SHA256() || s.Delete != nil {
			return zero, ErrProfileConflict
		}
		if s.Ready {
			if e = verifySnapshotPair(ctx, dir, s.Intent); e != nil {
				return zero, e
			}
			return snapshotResult(c, s.Intent.Manifest, "ready"), nil
		}
	}
	stage = "source_profile"
	entries, e := f.entries()
	if e != nil {
		return zero, e
	}
	// Service-split qualification runs in its own smoke lane. Its profile
	// differs from both the fleet routing profile and each tenant owner profile.
	qualifiedProfile := f.p
	if f.qualification != nil {
		qualifiedProfile = f.qualification.profile
	}
	entry, ok := entries[c.SourceStartOperationID]
	if !ok || entry.Owner != c.DiskOwnerOperationID || entry.CommandSHA256 != c.SourceStartCommandSHA256 || !sameRuntimeProfile(entry.RuntimeProfile, c.RuntimeProfile) || entry.RuntimeProfileSHA256 != c.RuntimeProfileSHA256 || c.KernelSHA256 != f.p.Kernel.SHA256 || c.RootFSSHA256 != f.p.RootFS.SHA256 || c.DataDiskSHA256 != f.p.DataDisk.SHA256 || c.InitrdSHA256 != profileInitrdHash(f.p) || c.QualifiedProfileSHA256 != profileHash(qualifiedProfile) {
		return zero, ErrProfileConflict
	}
	stage = "resources"
	_, _, resources, e := f.resourceUsage(entries)
	if e != nil {
		return zero, e
	}
	stage = "workspace"
	m, e := f.manager(entry)
	if e != nil {
		return zero, e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.session != nil || m.guestExecPending() || f.checkpointActivities[entry.Owner] != nil {
		return zero, ErrBusy
	}
	lock, e := m.snapshotLock()
	if e != nil {
		return zero, e
	}
	defer lock.Close()
	stage = "stopped_source"
	st, e := m.snapshotStopped(ctx, lock, c)
	if e != nil {
		return zero, e
	}
	stage = "lineage"
	lineage, e := readRestartLineage(m.p.Workspace)
	if e != nil {
		return zero, e
	}
	if _, ok := lineage.Successors[c.SourceStartOperationID]; ok {
		return zero, ErrProfileConflict
	}
	if e = restartNotDeletedAt(lock, c.SourceStartOperationID, c.DiskOwnerOperationID); e != nil {
		return zero, e
	}
	stage = "resource_release"
	if e = persistentDeleteResourcesAbsent(c.SourceStartOperationID); e != nil {
		return zero, e
	}
	if !exists {
		stage = "record_limit"
		if len(states) >= 512 {
			return zero, ErrBusy
		}
		stage = "source_seals"
		root, data, e := snapshotSourceSeals(ctx, m.p, st)
		if e != nil {
			return zero, e
		}
		if root.Bytes != st.Shutdown.RootFilesystem.FilesystemBytes || data.Bytes != st.Shutdown.DataFilesystem.FilesystemBytes {
			return zero, ErrRecoveryRequired
		}
		stage = "capacity"
		// Count independently from historical owner headroom. Inspect other owners
		// before taking the source manager mutex (usage itself locks managers).
		resources.DiskMiB += (root.Bytes + data.Bytes + (1 << 20) - 1) >> 20
		if !resources.fits(f.limits) {
			return zero, ErrBusy
		}
		if e = f.qualificationResourceCapacity(resources.MemoryMiB, resources.DiskMiB); e != nil {
			return zero, e
		}
		manifest := SnapshotManifest{Version: 1, Command: c.Canonical(), Consistency: "offline", Durability: "local_ready", Root: SnapshotDisk{root.Bytes, root.SHA256}, Data: SnapshotDisk{data.Bytes, data.SHA256}, CreatedAt: time.Now().UTC()}
		s.Intent = snapshotRecord{Command: c.Canonical(), Manifest: manifest, Root: root, Data: data}
		stage = "intent"
		if e = snapshotWrite(dir, c.SnapshotID+".intent.json", s.Intent); e != nil {
			return zero, e
		}
	}
	stage = "pair"
	if e = publishSnapshotPair(ctx, dir, m.p, s.Intent); e != nil {
		return zero, e
	}
	stage = "ready"
	if e = snapshotWrite(dir, c.SnapshotID+".ready.json", s.Intent); e != nil {
		return zero, e
	}
	return snapshotResult(c, s.Intent.Manifest, "ready"), nil
}
func snapshotEqual(raw []byte, v any) bool {
	b, e := json.Marshal(v)
	return e == nil && reflect.DeepEqual(jsonRaw(raw), jsonRaw(b))
}

func (f *PersistentFleet) snapshotOwnerPending(owner string) (bool, error) {
	states, e := readSnapshots(filepath.Join(f.p.Workspace, "paired-snapshots"))
	if e != nil {
		return false, e
	}
	for _, s := range states {
		if !s.Ready && !s.Deleted && s.Intent.Command.DiskOwnerOperationID == owner {
			return true, nil
		}
	}
	return false, nil
}

// LookupSnapshot returns only an exact terminal operation. It never resumes a
// capture/delete or creates paths. Historical lookup needs no fresh qualification:
// the immutable command and completed local proof remain authoritative.
func (f *PersistentFleet) LookupSnapshot(ctx context.Context, c SnapshotCommand) (SnapshotResult, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var zero SnapshotResult
	if f.closed || !c.Valid() {
		return zero, false, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return zero, false, e
	}
	dir := filepath.Join(f.p.Workspace, "paired-snapshots")
	states, e := readSnapshots(dir)
	if e != nil {
		return zero, false, e
	}
	s, exists := states[c.SnapshotID]
	if !exists {
		return zero, false, nil
	}
	if c.Action == "create" {
		if s.Intent.Command.SHA256() != c.SHA256() {
			return zero, false, ErrProfileConflict
		}
		if s.Delete != nil || s.Deleted {
			return zero, false, ErrProfileConflict
		}
		if !s.Ready {
			return zero, false, nil
		}
		if e = verifySnapshotPair(ctx, dir, s.Intent); e != nil {
			return zero, false, e
		}
		out := snapshotResult(c, s.Intent.Manifest, "ready")
		if e = out.ValidateFor(c); e != nil {
			return zero, false, e
		}
		return out, true, nil
	}
	if !sameSnapshotSource(s.Intent.Command, c) || s.Intent.Manifest.SHA256() != c.SnapshotManifestSHA256 {
		return zero, false, ErrProfileConflict
	}
	if s.Delete != nil && s.Delete.SHA256() != c.SHA256() {
		return zero, false, ErrProfileConflict
	}
	if !s.Deleted {
		return zero, false, nil
	}
	if e = snapshotDeletedPairAbsent(ctx, dir, s.Intent); e != nil {
		return zero, false, e
	}
	out := snapshotResult(c, s.Intent.Manifest, "deleted")
	if e = out.ValidateFor(c); e != nil {
		return zero, false, e
	}
	return out, true, nil
}
