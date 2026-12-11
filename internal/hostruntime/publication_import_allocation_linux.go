//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

const publicationAllocationLimit = 16

type publicationAllocation struct {
	Version         int                      `json:"version"`
	Attempt         int                      `json:"attempt"`
	DirectoryDevice uint64                   `json:"directory_device"`
	DirectoryInode  uint64                   `json:"directory_inode"`
	UID             uint32                   `json:"uid"`
	GID             uint32                   `json:"gid"`
	Pair            publicationPairOwnership `json:"pair"`
}
type publicationAllocationState struct {
	Record            publicationAllocation
	Retired, Complete bool
}

func allocationName(n int, kind string) string { return fmt.Sprintf("%02d.%s.json", n, kind) }
func allocationDir(p Profile) string {
	return filepath.Join(p.Workspace, "publication-import-allocation")
}
func allocationHook(h func(string) error, point string) error {
	if h != nil {
		return h(point)
	}
	return nil
}

// allocationWrite publishes complete immutable JSON without a visible partial-write window.
func allocationWrite(dir, name string, value any) error {
	return publicationAtomicWrite(dir, name, value, nil)
}

// publicationAtomicWrite is scoped to publication import records. The hook is
// supplied only by same-package tests; production entry points always pass nil.
func publicationAtomicWrite(dir, name string, value any, hook func(string) error) error {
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
func readPublicationAllocations(p Profile, s PublicationRestoreSpec) ([]publicationAllocationState, error) {
	dir := allocationDir(p)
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
func allocationCheckDirectory(fd int, r publicationAllocation) error {
	var st unix.Stat_t
	if e := unix.Fstat(fd, &st); e != nil {
		return e
	}
	if uint64(st.Dev) != r.DirectoryDevice || st.Ino != r.DirectoryInode {
		return ErrRecoveryRequired
	}
	return nil
}

// allocationInspect rejects every unexpected entry before any cleanup occurs.
func allocationInspect(fd int, p Profile, pair publicationPairOwnership) (int, error) {
	f, e := os.Open(filepath.Join("/proc/self/fd", strconv.Itoa(fd)))
	if e != nil {
		return 0, e
	}
	names, e := f.Readdirnames(3)
	f.Close()
	if e != nil && e != io.EOF {
		return 0, e
	}
	if len(names) > 2 {
		return 0, ErrRecoveryRequired
	}
	for _, name := range names {
		var want retainedDiskSeal
		switch name {
		case "root.ext4":
			want = pair.Root
		case "data.ext4":
			want = pair.Data
		default:
			return 0, ErrRecoveryRequired
		}
		var st unix.Stat_t
		if e = unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
			return 0, e
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != p.UID || st.Gid != p.GID || st.Nlink != 1 || st.Size != want.Bytes || uint64(st.Dev) != want.Device || st.Ino != want.Inode {
			return 0, ErrRecoveryRequired
		}
	}
	return len(names), nil
}
func allocationRemove(ctx context.Context, fd int, p Profile, r publicationAllocation, h func(string) error) error {
	if e := allocationCheckDirectory(fd, r); e != nil {
		return e
	}
	if _, e := allocationInspect(fd, p, r.Pair); e != nil {
		return e
	}
	for _, role := range []string{"root", "data"} {
		if e := ctx.Err(); e != nil {
			return e
		}
		if _, e := allocationInspect(fd, p, r.Pair); e != nil {
			return e
		}
		if e := unix.Unlinkat(fd, role+".ext4", 0); e != nil && e != unix.ENOENT {
			return e
		}
		if e := unix.Fsync(fd); e != nil {
			return e
		}
		if e := allocationHook(h, role+"-unlinked"); e != nil {
			return e
		}
	}
	n, e := allocationInspect(fd, p, r.Pair)
	if e != nil {
		return e
	}
	if n != 0 {
		return ErrRecoveryRequired
	}
	return nil
}
func allocatePublicationPair(ctx context.Context, p Profile, s PublicationRestoreSpec) error {
	return allocatePublicationPairWithHook(ctx, p, s, nil)
}
func allocatePublicationPairWithHook(ctx context.Context, p Profile, s PublicationRestoreSpec, h func(string) error) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	states, e := readPublicationAllocations(p, s)
	if e != nil {
		return e
	}
	jail, e := makeRestartJail(p, s.Restore.OperationID)
	if e != nil {
		return e
	}
	defer unix.Close(jail)
	// Legacy completed imports remain readable, but unknown legacy files are never adopted.
	owned, e := importOwnership(p, s)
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
			return allocationWrite(allocationDir(p), allocationName(len(states), "complete"), states[len(states)-1].Record)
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
				return finalizePublicationAllocation(p, last.Record, h)
			}
			if e = allocationRemove(ctx, jail, p, last.Record, h); e != nil {
				return e
			}
			if e = allocationWrite(allocationDir(p), allocationName(last.Record.Attempt, "retired"), last.Record); e != nil {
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
	dir := allocationDir(p)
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
	if e = allocationWrite(dir, allocationName(r.Attempt, "intent"), r); e != nil {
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
	return finalizePublicationAllocation(p, r, h)
}
func finalizePublicationAllocation(p Profile, r publicationAllocation, h func(string) error) error {
	if e := allocationWrite(p.Workspace, "publication-import-disks.json", r.Pair); e != nil {
		return e
	}
	if e := allocationHook(h, "ownership-durable"); e != nil {
		return e
	}
	if e := allocationWrite(allocationDir(p), allocationName(r.Attempt, "complete"), r); e != nil {
		return e
	}
	return allocationHook(h, "complete-durable")
}

// Active allocation intent is sufficient to clean a partial pair, but never unknown files.
func removePublicationAllocation(ctx context.Context, p Profile, s PublicationRestoreSpec) error {
	states, e := readPublicationAllocations(p, s)
	if e != nil {
		return e
	}
	if len(states) == 0 {
		return publicationImportPairAbsent(p, s)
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
	return allocationWrite(allocationDir(p), allocationName(last.Record.Attempt, "retired"), last.Record)
}
