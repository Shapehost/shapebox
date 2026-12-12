//go:build linux

package hostruntime

// SEC-90 slice 5e: the path forms of the publication import, for the
// comparisons with the descriptor forms (sec90_slice5e_linux_test.go). Each
// is the base's code (with the durable hook wrappers of the slice's first
// commit), renamed sec90Path...; the helpers the slice did not change are
// called as they are.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"golang.org/x/sys/unix"
)

func sec90PathReadPublicationImport(workspace string) (PublicationImportStatus, error) {
	var s PublicationImportStatus
	raw, e := readJournalMode(filepath.Join(workspace, "publication-import.json"), true)
	if e != nil {
		return s, e
	}
	if decode(raw, &s) != nil || !s.ValidFor(s.Spec) || s.State != "receiving" {
		return s, ErrRecoveryRequired
	}
	prepared, e := readJournalMode(filepath.Join(workspace, "publication-import-prepared.json"), true)
	if e == nil {
		var p PublicationImportStatus
		if decode(prepared, &p) != nil || !p.ValidFor(s.Spec) || p.State != "prepared" {
			return s, ErrRecoveryRequired
		}
		return p, nil
	}
	if !os.IsNotExist(e) {
		return s, e
	}
	// The first durable prepared record seals writes even if a crash precedes
	// the redundant import receipt. It is the same record consumed by m.Start.
	raw, e = readJournalMode(filepath.Join(workspace, "restore-prepared.json"), true)
	if e == nil {
		r := snapshotRestoreRecord{Spec: s.Spec.Restore, Manifest: s.Spec.Source.Snapshot}
		if !snapshotEqual(raw, r) {
			return s, ErrRecoveryRequired
		}
		s.State = "prepared"
		return s, nil
	}
	if !os.IsNotExist(e) {
		return s, e
	}
	return s, nil
}

func (f *PersistentFleet) sec90PathLookupPublicationRestore(ctx context.Context, s PublicationRestoreSpec) (PublicationImportStatus, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PublicationImportStatus
	if !s.Valid() {
		return z, false, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, false, e
	}
	// Receipt-only: do not create a manager or directories for an unknown import.
	raw, e := readJournalMode(filepath.Join(f.dir, s.Restore.OperationID, "publication-import.json"), true)
	if os.IsNotExist(e) {
		return z, false, nil
	}
	if e != nil {
		return z, false, e
	}
	if decode(raw, &z) != nil || !z.ValidFor(s) {
		return PublicationImportStatus{}, false, ErrProfileConflict
	}
	z, e = sec90PathReadPublicationImport(filepath.Join(f.dir, s.Restore.OperationID))
	return z, e == nil, e
}

// The optional boundary observer is per-call and used only by package tests.
func (f *PersistentFleet) sec90PathBeginPublicationRestore(ctx context.Context, s PublicationRestoreSpec, boundary func(string) error) (PublicationImportStatus, error) {
	observe := func(point string) error {
		if boundary != nil {
			return boundary(point)
		}
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PublicationImportStatus
	if f.closed || !s.Valid() || f.p.Initrd == nil || !f.p.supportsRuntimeProfile(s.Restore.RuntimeProfile) {
		return z, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, e
	}
	if e := f.sec90PathPublicationImportFence(s); e != nil {
		return z, e
	}
	if f.publicationImportLease != nil {
		return z, ErrBusy
	}
	source := s.Source.Snapshot.Command
	if source.InitrdSHA256 != profileInitrdHash(f.p) || source.KernelSHA256 != f.p.Kernel.SHA256 || source.RootFSSHA256 != f.p.RootFS.SHA256 || source.DataDiskSHA256 != f.p.DataDisk.SHA256 {
		return z, ErrProfileConflict
	}
	entries, e := f.entries()
	if e != nil {
		return z, e
	}
	v, exists := entries[s.Restore.OperationID]
	if !exists {
		if len(entries) >= 1024 {
			return z, ErrBusy
		}
		if e = f.acquireRuntime(); e != nil {
			return z, e
		}
		defer f.sec90PathReleaseIdle()
		if e = f.admission(entries, s.Restore.OperationID, true, s.Restore.RuntimeProfile); e != nil {
			return z, e
		}
		uid := f.limits.UIDBase
		for _, entry := range entries {
			if entry.RuntimeUID >= uid {
				uid = entry.RuntimeUID + 1
			}
		}
		if uid >= f.limits.UIDBase+1024 {
			return z, ErrBusy
		}
		// W8 (docs/fleet-route-retention.md §3.3, §7).
		if e = f.refuseRetiredRouteReuse(entries, s.Restore.OperationID); e != nil {
			return z, e
		}
		if e = f.rootHistoryAdmission(); e != nil {
			return z, e
		}
		v = fleetEntry{Version: 1, Owner: s.Restore.OperationID, OperationID: s.Restore.OperationID, CommandSHA256: s.Restore.CommandSHA256, ProfileSHA256: profileHash(f.p), RuntimeUID: uid, RuntimeGID: f.limits.GIDBase + uid - f.limits.UIDBase, NetworkMode: s.Restore.NetworkMode, RuntimeProfile: cloneRuntimeProfile(s.Restore.RuntimeProfile), RuntimeProfileSHA256: profileRuntimeHash(s.Restore.RuntimeProfile), RestoreManifestSHA256: s.Restore.ManifestSHA256}
		if e = sec90PathPublicationAdmissionWrite(f.dir, s.Restore.OperationID+".json", v); e != nil {
			return z, e
		}
	}
	if e = observe("route-only"); e != nil {
		return z, e
	}
	m, e := f.publicationImportManager(s)
	if e != nil {
		return z, e
	}
	if e = observe("workspace-noimport"); e != nil {
		return z, e
	}
	old, e := sec90PathReadPublicationImport(m.p.Workspace)
	if e == nil {
		if !old.ValidFor(s) {
			return z, ErrProfileConflict
		}
		if old.State == "receiving" {
			if e = sec90PathPublicationAdmissionWrite(m.p.Workspace, "restore.json", snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}); e != nil {
				return z, e
			}
			if e = sec90PathAllocatePublicationPair(ctx, m.p, s); e != nil {
				return z, e
			}
		}
		return old, nil
	}
	if !os.IsNotExist(e) {
		return z, e
	}
	// Existing ordinary restore intents cannot be adopted by an import.
	if _, e = readRestore(m.p.Workspace); !os.IsNotExist(e) {
		return z, ErrProfileConflict
	}
	z = PublicationImportStatus{Version: 1, Spec: s, CommandSHA256: s.Restore.CommandSHA256, State: "receiving"}
	if e = sec90PathPublicationAdmissionWrite(m.p.Workspace, "publication-import.json", z); e != nil {
		return z, e
	}
	if e = observe("import-norestore"); e != nil {
		return z, e
	}
	if e = sec90PathPublicationAdmissionWrite(m.p.Workspace, "restore.json", snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}); e != nil {
		return z, e
	}
	if e = observe("restore-noallocation"); e != nil {
		return z, e
	}
	if e = sec90PathAllocatePublicationPair(ctx, m.p, s); e != nil {
		return z, e
	}
	return z, nil
}

func (f *PersistentFleet) sec90PathWritePublicationRestoreChunk(ctx context.Context, s PublicationRestoreSpec, role string, index int64, payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || !s.Valid() {
		return ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := f.sec90PathPublicationImportFence(s); e != nil {
		return e
	}
	if f.publicationImportLease != nil {
		return ErrBusy
	}
	m, e := f.publicationImportManager(s)
	if e != nil {
		return e
	}
	status, e := sec90PathReadPublicationImport(m.p.Workspace)
	if e != nil {
		return e
	}
	if !status.ValidFor(s) || status.State != "receiving" {
		return ErrProfileConflict
	}
	return sec90PathWritePublicationChunk(ctx, m.p, s, role, index, payload)
}

// The writer injection is per-call for package crash tests. Production always
// uses atomic publication; no externally supplied fault configuration is read.
func (f *PersistentFleet) sec90PathSealPublicationRestore(ctx context.Context, s PublicationRestoreSpec, publish func(string, string, any) error) (PublicationImportStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PublicationImportStatus
	if f.closed || !s.Valid() {
		return z, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, e
	}
	if e := f.sec90PathPublicationImportFence(s); e != nil {
		return z, e
	}
	if f.publicationImportLease != nil {
		return z, ErrBusy
	}
	m, e := f.publicationImportManager(s)
	if e != nil {
		return z, e
	}
	status, e := sec90PathReadPublicationImport(m.p.Workspace)
	if e != nil {
		return z, e
	}
	if !status.ValidFor(s) {
		return z, ErrProfileConflict
	}
	if status.State == "prepared" {
		return status, nil
	}
	done := make(chan struct{})
	f.publicationImportLease = done
	workCtx, cancel := context.WithCancel(ctx)
	f.publicationImportOwner = s.Restore.OperationID
	f.publicationImportCommand = s.Restore.CommandSHA256
	f.publicationImportCancel = cancel
	stop := func() bool { return false }
	if f.ctx != nil {
		stop = context.AfterFunc(f.ctx, cancel)
	}
	f.mu.Unlock()
	e = sec90PathSealPublicationPair(workCtx, m.p, s)
	cancel()
	stop()
	f.mu.Lock()
	f.publicationImportLease = nil
	f.publicationImportOwner = ""
	f.publicationImportCommand = ""
	f.publicationImportCancel = nil
	close(done)
	if e != nil {
		return z, e
	}
	if f.closed {
		return z, ErrRecoveryRequired
	}
	if e = ctx.Err(); e != nil {
		return z, e
	}
	if e = f.sec90PathPublicationImportFence(s); e != nil {
		return z, e
	}
	r := snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}
	if e = publish(m.p.Workspace, "restore-prepared.json", r); e != nil {
		return z, e
	}
	status.State = "prepared"
	if e = publish(m.p.Workspace, "publication-import-prepared.json", status); e != nil {
		return z, e
	}
	return status, nil
}

func (f *PersistentFleet) sec90PathStartPublicationRestore(ctx context.Context, s PublicationRestoreSpec) (PersistentStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PersistentStatus
	if f.closed || !s.Valid() {
		return z, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, e
	}
	if e := f.sec90PathPublicationImportFence(s); e != nil {
		return z, e
	}
	if f.publicationImportLease != nil {
		return z, ErrBusy
	}
	m, e := f.publicationImportManager(s)
	if e != nil {
		return z, e
	}
	status, e := sec90PathReadPublicationImport(m.p.Workspace)
	if e != nil {
		return z, e
	}
	if !status.ValidFor(s) || status.State != "prepared" {
		return z, ErrRecoveryRequired
	}
	if existing, e := m.Inspect(ctx, s.Restore.OperationID); e == nil {
		return existing, nil
	} else if !errors.Is(e, ErrNotFound) {
		return z, e
	}
	if e = f.acquireRuntime(); e != nil {
		return z, e
	}
	defer f.sec90PathReleaseIdle()
	entries, e := f.entries()
	if e != nil {
		return z, e
	}
	if e = f.admission(entries, s.Restore.OperationID, false, s.Restore.RuntimeProfile); e != nil {
		return z, e
	}
	return m.Start(ctx, s.Restore.OperationID, s.Restore.CommandSHA256)
}

func sec90PathImportOwnership(p Profile, s PublicationRestoreSpec) (publicationPairOwnership, error) {
	var seals publicationPairOwnership
	raw, e := readJournalMode(filepath.Join(p.Workspace, "publication-import-disks.json"), true)
	if e != nil {
		return seals, e
	}
	if e != nil || decode(raw, &seals) != nil || seals.CommandSHA256 != s.Restore.CommandSHA256 || seals.Root.Bytes != s.Source.Snapshot.Root.Bytes || seals.Root.SHA256 != s.Source.Snapshot.Root.SHA256 || seals.Data.Bytes != s.Source.Snapshot.Data.Bytes || seals.Data.SHA256 != s.Source.Snapshot.Data.SHA256 || seals.Root.Inode == 0 || seals.Data.Inode == 0 {
		return seals, ErrRecoveryRequired
	}
	return seals, nil
}

func sec90PathWritePublicationChunk(ctx context.Context, p Profile, s PublicationRestoreSpec, role string, index int64, payload []byte) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if (role != "root" && role != "data") || index < 0 {
		return ErrInvalid
	}
	seals, e := sec90PathImportOwnership(p, s)
	if e != nil {
		return e
	}
	want := seals.Root
	if role == "data" {
		want = seals.Data
	}
	if index > (want.Bytes-1)/snapshotexport.ChunkBytes {
		return ErrInvalid
	}
	offset := index * snapshotexport.ChunkBytes
	length := min(snapshotexport.ChunkBytes, want.Bytes-offset)
	if int64(len(payload)) != length {
		return ErrInvalid
	}
	jail, e := openRetainedJail(p.Workspace, s.Restore.OperationID)
	if e != nil {
		return e
	}
	defer unix.Close(jail)
	fd, e := unix.Openat2(jail, role+".ext4", &unix.OpenHow{Flags: unix.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return e
	}
	file := os.NewFile(uintptr(fd), role)
	defer file.Close()
	var before, after unix.Stat_t
	if e = unix.Fstat(fd, &before); e != nil {
		return e
	}
	valid := func(st unix.Stat_t) bool {
		return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0777 == 0600 && st.Uid == p.UID && st.Gid == p.GID && st.Nlink == 1 && st.Size == want.Bytes && uint64(st.Dev) == want.Device && st.Ino == want.Inode
	}
	if !valid(before) {
		return ErrRecoveryRequired
	}
	n, e := file.WriteAt(payload, offset)
	if e != nil {
		return e
	}
	if n != len(payload) {
		return ErrRecoveryRequired
	}
	if e = file.Sync(); e != nil {
		return e
	}
	if e = unix.Fstat(fd, &after); e != nil || !valid(after) {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}

func sec90PathSealPublicationPair(ctx context.Context, p Profile, s PublicationRestoreSpec) error {
	expected, e := sec90PathImportOwnership(p, s)
	if e != nil {
		return e
	}
	root, data, e := sealRetainedPair(ctx, p, s.Restore.OperationID)
	if e != nil {
		return e
	}
	if root != expected.Root || data != expected.Data {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}

func sec90PathAllocationDir(p Profile) string {
	return filepath.Join(p.Workspace, "publication-import-allocation")
}

// sec90PathAllocationWrite publishes complete immutable JSON without a visible partial-write window.
func sec90PathAllocationWrite(dir, name string, value any) error {
	return sec90PathPublicationAtomicWrite(dir, name, value, nil)
}

// sec90PathPublicationAtomicWrite is scoped to publication import records. The hook is
// supplied only by same-package tests; production entry points always pass nil.
func sec90PathPublicationAtomicWrite(dir, name string, value any, hook func(string) error) error {
	raw, e := readJournalMode(filepath.Join(dir, name), true)
	if e == nil {
		if !snapshotEqual(raw, value) {
			return ErrProfileConflict
		}
		return syncDir(dir)
	}
	if !os.IsNotExist(e) {
		return e
	}
	if e = trusted(dir, true); e != nil {
		return e
	}
	d, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(d)
	fd, e := unix.Openat(d, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	b, e := json.Marshal(value)
	if e != nil {
		return e
	}
	label := "publication:" + name
	if _, e = durableWriter(f, label).Write(b); e != nil {
		return e
	}
	if e = durableSyncFile(f, label); e != nil {
		return e
	}
	if e = allocationHook(hook, "record-synced"); e != nil {
		return e
	}
	if e = durableNamespace("link", label, func() error { return unix.Linkat(fd, "", d, name, unix.AT_EMPTY_PATH) }); e != nil {
		return e
	}
	if e = allocationHook(hook, "record-linked"); e != nil {
		return e
	}
	if e = durableSyncDir(d, "dir:"+filepath.Base(dir)); e != nil {
		return e
	}
	return allocationHook(hook, "record-durable")
}

func sec90PathReadPublicationAllocations(p Profile, s PublicationRestoreSpec) ([]publicationAllocationState, error) {
	dir := sec90PathAllocationDir(p)
	if e := trusted(dir, true); os.IsNotExist(e) {
		return nil, nil
	} else if e != nil {
		return nil, e
	}
	info, e := os.Lstat(dir)
	if e != nil || info.Mode().Perm() != 0700 {
		return nil, ErrRecoveryRequired
	}
	f, e := os.Open(dir)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	names, e := f.Readdirnames(publicationAllocationLimit*3 + 1)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(names) > publicationAllocationLimit*3 {
		return nil, ErrRecoveryRequired
	}
	records := map[int]map[string]publicationAllocation{}
	for _, name := range names {
		var n int
		var kind string
		for i := 1; i <= publicationAllocationLimit; i++ {
			for _, k := range []string{"intent", "retired", "complete"} {
				if name == allocationName(i, k) {
					n = i
					kind = k
				}
			}
		}
		if n == 0 {
			return nil, ErrRecoveryRequired
		}
		raw, e := readJournalFile(filepath.Join(dir, name), true)
		var r publicationAllocation
		if e != nil || decode(raw, &r) != nil || r.Version != 1 || r.Attempt != n || r.DirectoryInode == 0 || r.UID != p.UID || r.GID != p.GID || r.Pair.CommandSHA256 != s.Restore.CommandSHA256 || r.Pair.Root.Inode == 0 || r.Pair.Data.Inode == 0 || r.Pair.Root.Inode == r.Pair.Data.Inode || r.Pair.Root.Device != r.DirectoryDevice || r.Pair.Data.Device != r.DirectoryDevice || r.Pair.Root.Bytes != s.Source.Snapshot.Root.Bytes || r.Pair.Data.Bytes != s.Source.Snapshot.Data.Bytes || r.Pair.Root.SHA256 != s.Source.Snapshot.Root.SHA256 || r.Pair.Data.SHA256 != s.Source.Snapshot.Data.SHA256 {
			return nil, ErrRecoveryRequired
		}
		if records[n] == nil {
			records[n] = map[string]publicationAllocation{}
		}
		records[n][kind] = r
	}
	// One directory barrier for every record read above (see scanJournal).
	if e := syncDir(dir); e != nil {
		return nil, e
	}
	out := make([]publicationAllocationState, 0, len(records))
	for n := 1; n <= len(records); n++ {
		m := records[n]
		r, ok := m["intent"]
		if !ok {
			return nil, ErrRecoveryRequired
		}
		state := publicationAllocationState{Record: r}
		for _, k := range []string{"retired", "complete"} {
			if other, ok := m[k]; ok {
				if other != r {
					return nil, ErrRecoveryRequired
				}
				if k == "retired" {
					state.Retired = true
				} else {
					state.Complete = true
				}
			}
		}
		if state.Retired && state.Complete || n < len(records) && !state.Retired {
			return nil, ErrRecoveryRequired
		}
		out = append(out, state)
	}
	return out, nil
}

func sec90PathAllocatePublicationPairWithHook(ctx context.Context, p Profile, s PublicationRestoreSpec, h func(string) error) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	states, e := sec90PathReadPublicationAllocations(p, s)
	if e != nil {
		return e
	}
	jail, e := makeRestartJail(p, s.Restore.OperationID)
	if e != nil {
		return e
	}
	defer unix.Close(jail)
	// Legacy completed imports remain readable, but unknown legacy files are never adopted.
	owned, e := sec90PathImportOwnership(p, s)
	if e == nil {
		if len(states) > 0 {
			last := states[len(states)-1]
			if last.Retired || last.Record.Pair != owned {
				return ErrRecoveryRequired
			}
			if e = allocationCheckDirectory(jail, last.Record); e != nil {
				return e
			}
		}
		n, e := allocationInspect(jail, p, owned)
		if e != nil {
			return e
		}
		if n != 2 {
			return ErrRecoveryRequired
		}
		if len(states) > 0 {
			return sec90PathAllocationWrite(sec90PathAllocationDir(p), allocationName(len(states), "complete"), states[len(states)-1].Record)
		}
		return nil
	}
	if !os.IsNotExist(e) {
		return e
	}
	if len(states) > 0 {
		last := states[len(states)-1]
		if last.Complete {
			return ErrRecoveryRequired
		}
		if !last.Retired {
			if e = allocationCheckDirectory(jail, last.Record); e != nil {
				return e
			}
			n, e := allocationInspect(jail, p, last.Record.Pair)
			if e != nil {
				return e
			}
			if n == 2 {
				if e = unix.Fsync(jail); e != nil {
					return e
				}
				return sec90PathFinalizePublicationAllocation(p, last.Record, h)
			}
			if e = allocationRemove(ctx, jail, p, last.Record, h); e != nil {
				return e
			}
			if e = sec90PathAllocationWrite(sec90PathAllocationDir(p), allocationName(last.Record.Attempt, "retired"), last.Record); e != nil {
				return e
			}
			if e = allocationHook(h, "attempt-retired"); e != nil {
				return e
			}
		}
	}
	// With no live ownership intent, only an empty destination is eligible.
	if n, e := allocationInspect(jail, p, publicationPairOwnership{}); e != nil || n != 0 {
		if e != nil {
			return e
		}
		return ErrRecoveryRequired
	}
	if len(states) >= publicationAllocationLimit {
		return ErrBusy
	}
	dir := sec90PathAllocationDir(p)
	if e = durableNamespace("mkdir", "publication-import-allocation-dir", func() error { return os.Mkdir(dir, 0700) }); e != nil && !os.IsExist(e) {
		return e
	}
	if e = trusted(dir, true); e != nil {
		return e
	}
	if e = syncDir(p.Workspace); e != nil {
		return e
	}
	var st unix.Stat_t
	if e = unix.Fstat(jail, &st); e != nil {
		return e
	}
	r := publicationAllocation{Version: 1, Attempt: len(states) + 1, DirectoryDevice: uint64(st.Dev), DirectoryInode: st.Ino, UID: p.UID, GID: p.GID, Pair: publicationPairOwnership{CommandSHA256: s.Restore.CommandSHA256}}
	fds := []int{}
	defer func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	}()
	for i, role := range []string{"root", "data"} {
		if e = ctx.Err(); e != nil {
			return e
		}
		disk := s.Source.Snapshot.Root
		if i == 1 {
			disk = s.Source.Snapshot.Data
		}
		fd, e := unix.Openat(jail, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
		if e != nil {
			return e
		}
		fds = append(fds, fd)
		if e = unix.Ftruncate(fd, disk.Bytes); e != nil {
			return e
		}
		if e = unix.Fchown(fd, int(p.UID), int(p.GID)); e != nil {
			return e
		}
		if e = unix.Fchmod(fd, 0600); e != nil {
			return e
		}
		if e = unix.Fsync(fd); e != nil {
			return e
		}
		var st unix.Stat_t
		if e = unix.Fstat(fd, &st); e != nil {
			return e
		}
		if st.Nlink != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size != disk.Bytes || st.Uid != p.UID || st.Gid != p.GID || st.Mode&0777 != 0600 || uint64(st.Dev) != r.DirectoryDevice {
			return ErrRecoveryRequired
		}
		seal := retainedDiskSeal{SHA256: disk.SHA256, Bytes: disk.Bytes, Device: uint64(st.Dev), Inode: st.Ino}
		if i == 0 {
			r.Pair.Root = seal
		} else {
			r.Pair.Data = seal
		}
		if e = allocationHook(h, "tmp-"+role+"-synced"); e != nil {
			return e
		}
	}
	if e = sec90PathAllocationWrite(dir, allocationName(r.Attempt, "intent"), r); e != nil {
		return e
	}
	if e = allocationHook(h, "attempt-durable"); e != nil {
		return e
	}
	for i, role := range []string{"root", "data"} {
		if e = ctx.Err(); e != nil {
			return e
		}
		if e = unix.Linkat(fds[i], "", jail, role+".ext4", unix.AT_EMPTY_PATH); e != nil {
			return e
		}
		if e = allocationHook(h, role+"-linked"); e != nil {
			return e
		}
		if e = unix.Fsync(jail); e != nil {
			return e
		}
		if e = allocationHook(h, role+"-link-durable"); e != nil {
			return e
		}
	}
	n, e := allocationInspect(jail, p, r.Pair)
	if e != nil {
		return e
	}
	if n != 2 {
		return ErrRecoveryRequired
	}
	return sec90PathFinalizePublicationAllocation(p, r, h)
}

func sec90PathFinalizePublicationAllocation(p Profile, r publicationAllocation, h func(string) error) error {
	if e := sec90PathAllocationWrite(p.Workspace, "publication-import-disks.json", r.Pair); e != nil {
		return e
	}
	if e := allocationHook(h, "ownership-durable"); e != nil {
		return e
	}
	if e := sec90PathAllocationWrite(sec90PathAllocationDir(p), allocationName(r.Attempt, "complete"), r); e != nil {
		return e
	}
	return allocationHook(h, "complete-durable")
}

// Active allocation intent is sufficient to clean a partial pair, but never unknown files.
func sec90PathRemovePublicationAllocation(ctx context.Context, p Profile, s PublicationRestoreSpec) error {
	states, e := sec90PathReadPublicationAllocations(p, s)
	if e != nil {
		return e
	}
	if len(states) == 0 {
		return sec90PathPublicationImportPairAbsent(p, s)
	}
	last := states[len(states)-1]
	fd, e := openRetainedJail(p.Workspace, s.Restore.OperationID)
	if errors.Is(e, unix.ENOENT) {
		return ErrRecoveryRequired
	}
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	if e = allocationCheckDirectory(fd, last.Record); e != nil {
		return e
	}
	if last.Retired || last.Complete {
		// A missing final seal never authorizes deleting materialized files.
		// The prior empty-allocation abort contract still permits proven absence.
		n, err := allocationInspect(fd, p, last.Record.Pair)
		if err != nil {
			return err
		}
		if n != 0 {
			return ErrRecoveryRequired
		}
		return unix.Fsync(fd)
	}
	if e = allocationRemove(ctx, fd, p, last.Record, nil); e != nil {
		return e
	}
	return sec90PathAllocationWrite(sec90PathAllocationDir(p), allocationName(last.Record.Attempt, "retired"), last.Record)
}

func sec90PathPublicationImportPairAbsent(p Profile, s PublicationRestoreSpec) error {
	fd, e := openRetainedJail(p.Workspace, s.Restore.OperationID)
	if errors.Is(e, unix.ENOENT) {
		return nil
	}
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	file, e := os.Open(filepath.Join("/proc/self/fd", strconv.Itoa(fd)))
	if e != nil {
		return e
	}
	names, e := file.Readdirnames(3)
	file.Close()
	if e != nil && e != io.EOF {
		return e
	}
	if len(names) != 0 {
		return ErrRecoveryRequired
	}
	return nil
}

func sec90PathRemovePublicationImportPair(ctx context.Context, p Profile, s PublicationRestoreSpec) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	raw, e := readJournalMode(filepath.Join(p.Workspace, "publication-import-disks.json"), true)
	if os.IsNotExist(e) {
		return sec90PathRemovePublicationAllocation(ctx, p, s)
	}
	if e != nil {
		return e
	}
	var seals publicationPairOwnership
	if decode(raw, &seals) != nil {
		return ErrRecoveryRequired
	}
	expected, e := sec90PathImportOwnership(p, s)
	if e != nil {
		return e
	}
	fd, e := openRetainedJail(p.Workspace, s.Restore.OperationID)
	if errors.Is(e, unix.ENOENT) {
		return nil
	}
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	states, e := sec90PathReadPublicationAllocations(p, s)
	if e != nil {
		return e
	}
	if len(states) > 0 {
		last := states[len(states)-1]
		if last.Retired || last.Record.Pair != expected {
			return ErrRecoveryRequired
		}
		if e = allocationCheckDirectory(fd, last.Record); e != nil {
			return e
		}
	}
	handle, e := os.Open(filepath.Join("/proc/self/fd", strconv.Itoa(fd)))
	if e != nil {
		return e
	}
	names, e := handle.Readdirnames(3)
	handle.Close()
	if e != nil && e != io.EOF {
		return e
	}
	if len(names) > 2 {
		return ErrRecoveryRequired
	}
	for _, n := range names {
		if n != "root.ext4" && n != "data.ext4" {
			return ErrRecoveryRequired
		}
	}
	verify := func(name string, want retainedDiskSeal) error {
		var st unix.Stat_t
		e := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if e == unix.ENOENT {
			return nil
		}
		if e != nil {
			return e
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != p.UID || st.Gid != p.GID || st.Nlink != 1 || st.Size != want.Bytes || uint64(st.Dev) != want.Device || st.Ino != want.Inode {
			return ErrRecoveryRequired
		}
		return nil
	}
	for i, name := range []string{"root.ext4", "data.ext4"} {
		want := expected.Root
		if i == 1 {
			want = expected.Data
		}
		if e = verify(name, want); e != nil {
			return e
		}
	}
	for i, name := range []string{"root.ext4", "data.ext4"} {
		if e = ctx.Err(); e != nil {
			return e
		}
		want := expected.Root
		if i == 1 {
			want = expected.Data
		}
		if e = verify(name, want); e != nil {
			return e
		}
		if e = unix.Unlinkat(fd, name, 0); e != nil && e != unix.ENOENT {
			return e
		}
		if e = unix.Fsync(fd); e != nil {
			return e
		}
	}
	return sec90PathPublicationImportPairAbsent(p, s)
}

func sec90PathReadPublicationImportAborts(workspace string) (map[string]publicationImportAbortState, error) {
	out := map[string]publicationImportAbortState{}
	dir := filepath.Join(workspace, "publication-import-aborts")
	if e := trusted(dir, true); os.IsNotExist(e) {
		return out, nil
	} else if e != nil {
		return nil, e
	}
	info, e := os.Lstat(dir)
	if e != nil || info.Mode().Perm() != 0700 {
		return nil, ErrRecoveryRequired
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) > 2048 {
		return nil, ErrRecoveryRequired
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || len(name) < 33 || !operationPattern.MatchString(name[:32]) {
			return nil, ErrRecoveryRequired
		}
		op := name[:32]
		raw, e := readJournalFile(filepath.Join(dir, name), true)
		if e != nil {
			return nil, e
		}
		s := out[op]
		switch strings.TrimPrefix(name, op) {
		case ".closing.json":
			var a PublicationImportAbort
			if decode(raw, &a) != nil || !a.ValidFor(a.Spec) || a.Spec.Restore.OperationID != op {
				return nil, ErrRecoveryRequired
			}
			s.Abort = a
		case ".receipt.json":
			var r PublicationImportAbortReceipt
			if decode(raw, &r) != nil || !r.ValidFor(r.Abort) || r.Abort.Spec.Restore.OperationID != op {
				return nil, ErrRecoveryRequired
			}
			s.Receipt = &r
		default:
			return nil, ErrRecoveryRequired
		}
		out[op] = s
	}
	// One directory barrier for every record read above (see scanJournal).
	if e := syncDir(dir); e != nil {
		return nil, e
	}
	if len(out) > 1024 {
		return nil, ErrRecoveryRequired
	}
	ids := map[string]bool{}
	for _, s := range out {
		if !s.Abort.ValidFor(s.Abort.Spec) || ids[s.Abort.AbortOperationID] || s.Receipt != nil && !s.Receipt.ValidFor(s.Abort) {
			return nil, ErrRecoveryRequired
		}
		ids[s.Abort.AbortOperationID] = true
	}
	return out, nil
}

func (f *PersistentFleet) sec90PathPublicationImportFence(s PublicationRestoreSpec) error {
	states, e := sec90PathReadPublicationImportAborts(f.p.Workspace)
	if e != nil {
		return e
	}
	if a, ok := states[s.Restore.OperationID]; ok {
		if snapshotHash(a.Abort.Spec) != snapshotHash(s) {
			return ErrProfileConflict
		}
		return ErrRecoveryRequired
	}
	return nil
}

func sec90PathPublicationNeverStarted(workspace string) error {
	path := filepath.Join(workspace, "persistent")
	if e := trusted(path, true); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	entries, e := os.ReadDir(filepath.Join(workspace, "persistent"))
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	if len(entries) != 0 {
		return ErrProfileConflict
	}
	return nil
}

func (f *PersistentFleet) sec90PathAbortPublicationRestore(ctx context.Context, a PublicationImportAbort) (PublicationImportAbortReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PublicationImportAbortReceipt
	if f.closed || !a.ValidFor(a.Spec) {
		return z, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, e
	}
	states, e := sec90PathReadPublicationImportAborts(f.p.Workspace)
	if e != nil {
		return z, e
	}
	old, exists := states[a.Spec.Restore.OperationID]
	if exists {
		if old.Abort.SHA256() != a.SHA256() {
			return z, ErrProfileConflict
		}
		if old.Receipt != nil {
			return *old.Receipt, nil
		}
	} else {
		if len(states) >= 1024 {
			return z, ErrBusy
		}
		for _, other := range states {
			if other.Abort.AbortOperationID == a.AbortOperationID {
				return z, ErrProfileConflict
			}
		}
	}
	entries, e := f.entries()
	if e != nil {
		return z, e
	}
	var owner *Profile
	if v, ok := entries[a.Spec.Restore.OperationID]; ok {
		spec := a.Spec.Restore
		if v.Owner != spec.OperationID || v.CommandSHA256 != spec.CommandSHA256 || v.RestoreManifestSHA256 != spec.ManifestSHA256 || v.NetworkMode != spec.NetworkMode || !sameRuntimeProfile(v.RuntimeProfile, spec.RuntimeProfile) {
			return z, ErrProfileConflict
		}
		p := f.publicationAbortProfile(v)
		owner = &p
		if e = sec90PathPublicationNeverStarted(owner.Workspace); e != nil {
			return z, e
		}
		imported, err := sec90PathReadPublicationImport(owner.Workspace)
		if err == nil && !imported.ValidFor(a.Spec) {
			return z, ErrProfileConflict
		}
		if err != nil && !os.IsNotExist(err) {
			return z, err
		}
		if os.IsNotExist(err) {
			if _, err = readRestore(owner.Workspace); !os.IsNotExist(err) {
				return z, ErrRecoveryRequired
			}
		}
	}
	dir := filepath.Join(f.p.Workspace, "publication-import-aborts")
	if e = durableNamespace("mkdir", "publication-import-aborts-dir", func() error { return os.Mkdir(dir, 0700) }); e != nil && !os.IsExist(e) {
		return z, e
	}
	if e = trusted(dir, true); e != nil {
		return z, e
	}
	if e = syncDir(f.p.Workspace); e != nil {
		return z, e
	}
	if e = snapshotWrite(dir, a.Spec.Restore.OperationID+".closing.json", a); e != nil {
		return z, e
	}
	if f.publicationImportLease != nil && f.publicationImportOwner == a.Spec.Restore.OperationID {
		if f.publicationImportCommand != a.Spec.Restore.CommandSHA256 || f.publicationImportCancel == nil {
			return z, ErrRecoveryRequired
		}
		done := f.publicationImportLease
		f.publicationImportCancel()
		f.mu.Unlock()
		waitErr := error(nil)
		select {
		case <-done:
		case <-ctx.Done():
			waitErr = ctx.Err()
		case <-time.After(30 * time.Second):
			waitErr = ErrBusy
		}
		f.mu.Lock()
		if waitErr != nil {
			return z, waitErr
		}
		if f.closed {
			return z, ErrRecoveryRequired
		}
		states, e = sec90PathReadPublicationImportAborts(f.p.Workspace)
		if e != nil {
			return z, e
		}
		if current := states[a.Spec.Restore.OperationID]; current.Receipt != nil {
			return *current.Receipt, nil
		}
	}
	if e = ctx.Err(); e != nil {
		return z, e
	}
	if owner != nil {
		if e = sec90PathPublicationNeverStarted(owner.Workspace); e != nil {
			return z, e
		}
		if e = sec90PathRemovePublicationImportPair(ctx, *owner, a.Spec); e != nil {
			return z, e
		}
	}
	// Absent Begin has no materialized fleet directory, and the closing tombstone
	// now permanently rejects delayed Begin. Unknown directories fail entries().
	z = PublicationImportAbortReceipt{Version: 1, Abort: a, RemovedAt: time.Now().UTC()}
	if !z.ValidFor(a) {
		return PublicationImportAbortReceipt{}, ErrInvalid
	}
	if e = snapshotWrite(dir, a.Spec.Restore.OperationID+".receipt.json", z); e != nil {
		return PublicationImportAbortReceipt{}, e
	}
	f.sec90PathReleaseIdle()
	return z, nil
}

// Admission records retain their existing wire format and immutable comparison.
// A process crash exposes either no record or complete JSON, never a named
// partially written reservation/intent. Legacy malformed records remain held.
func sec90PathPublicationAdmissionWrite(dir, name string, value any) error {
	return sec90PathPublicationAtomicWrite(dir, name, value, nil)
}

func sec90PathAllocatePublicationPair(ctx context.Context, p Profile, s PublicationRestoreSpec) error {
	return sec90PathAllocatePublicationPairWithHook(ctx, p, s, nil)
}

// sec90PathPublicationAbortSettled is the base's aborted-import branch of
// the fleet's accounting (resourceUsage).
func (f *PersistentFleet) sec90PathPublicationAbortSettled(v fleetEntry, spec PublicationRestoreSpec) error {
	p := f.publicationAbortProfile(v)
	if e := sec90PathPublicationNeverStarted(p.Workspace); e != nil {
		return e
	}
	return sec90PathPublicationImportPairAbsent(p, spec)
}
