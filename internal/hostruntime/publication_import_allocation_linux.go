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
	"runtime"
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
func allocationHook(h func(string) error, point string) error {
	if h != nil {
		return h(point)
	}
	return nil
}

// allocationWriteAt publishes complete immutable JSON without a visible
// partial-write window below the directory descriptor dir.
func allocationWriteAt(dir *os.File, name string, value any) error {
	return publicationAtomicWriteAt(dir, name, value, nil)
}

// publicationAtomicWriteAt is scoped to publication import records, which it
// reads, creates (O_TMPFILE, then linkat) and fsyncs below the directory
// descriptor dir (SEC-90 slice 5e). A new record is created only in a
// directory that passes trusted's checks (publicationTrusted). The hook is
// supplied only by same-package tests; production entry points always pass
// nil.
func publicationAtomicWriteAt(dir *os.File, name string, value any, hook func(string) error) error {
	raw, e := readJournalModeAt(dir, name, true)
	if e == nil {
		if !snapshotEqual(raw, value) {
			return ErrProfileConflict
		}
		return syncJournalDir(dir)
	}
	if !os.IsNotExist(e) {
		return e
	}
	if e = publicationTrusted(dir); e != nil {
		return e
	}
	d := int(dir.Fd())
	defer runtime.KeepAlive(dir)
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
	if e = syncJournalDir(dir); e != nil {
		return e
	}
	return allocationHook(hook, "record-durable")
}

// readPublicationAllocations reads the allocation journal below the pinned
// owner workspace ws (SEC-90 slice 5e): the journal is checked on its
// descriptor as the path form checked it (trusted, then permission bits
// 0700), listed and read below it. It returns the journal it read, which
// the caller closes, for the writer to keep; nil when it is missing.
func readPublicationAllocations(ws *os.File, p Profile, s PublicationRestoreSpec) ([]publicationAllocationState, *os.File, error) {
	dir, e := openPublicationTrustedDir(ws, publicationAllocationName)
	if os.IsNotExist(e) {
		return nil, nil, nil
	}
	if e != nil {
		return nil, nil, e
	}
	states, e := readPublicationAllocationsIn(dir, p, s)
	if e != nil {
		dir.Close()
		return nil, nil, e
	}
	return states, dir, nil
}

// readPublicationAllocationsIn reads the allocation journal open at dir.
func readPublicationAllocationsIn(dir *os.File, p Profile, s PublicationRestoreSpec) ([]publicationAllocationState, error) {
	st, e := journalStat(dir)
	if e != nil || st.Mode&0o777 != 0o700 {
		return nil, ErrRecoveryRequired
	}
	names, e := listJournalAt(dir, publicationAllocationLimit*3+1)
	if e != nil {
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
		raw, e := readJournalAt(dir, name, true)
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
	if e := syncJournalDir(dir); e != nil {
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

// allocatePublicationPairAt allocates the import's pair below the pinned
// owner workspace ws (SEC-90 slice 5e): the allocation journal it read is the
// one it writes, and the jail, the seals and the records are opened, read and
// written below ws. The hook is supplied only by same-package tests.
func allocatePublicationPairAt(ctx context.Context, ws *os.File, p Profile, s PublicationRestoreSpec, h func(string) error) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	states, alloc, e := readPublicationAllocations(ws, p, s)
	if e != nil {
		return e
	}
	defer func() {
		if alloc != nil {
			alloc.Close()
		}
	}()
	jail, e := makeRestartJailAt(ws, s.Restore.OperationID)
	if e != nil {
		return e
	}
	defer unix.Close(jail)
	// Legacy completed imports remain readable, but unknown legacy files are never adopted.
	owned, e := importOwnershipAt(ws, s)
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
			return allocationWriteAt(alloc, allocationName(len(states), "complete"), states[len(states)-1].Record)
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
				return finalizePublicationAllocation(ws, alloc, last.Record, h)
			}
			if e = allocationRemove(ctx, jail, p, last.Record, h); e != nil {
				return e
			}
			if e = allocationWriteAt(alloc, allocationName(last.Record.Attempt, "retired"), last.Record); e != nil {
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
	dir, e := ensurePublicationTrustedDir(ws, publicationAllocationName, "publication-import-allocation-dir", alloc)
	if e != nil {
		return e
	}
	alloc = dir
	if e = syncJournalDir(ws); e != nil {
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
	if e = allocationWriteAt(alloc, allocationName(r.Attempt, "intent"), r); e != nil {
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
	return finalizePublicationAllocation(ws, alloc, r, h)
}

// finalizePublicationAllocation publishes the seals below the pinned owner
// workspace ws and the attempt's complete record in its allocation journal
// alloc.
func finalizePublicationAllocation(ws, alloc *os.File, r publicationAllocation, h func(string) error) error {
	if e := allocationWriteAt(ws, "publication-import-disks.json", r.Pair); e != nil {
		return e
	}
	if e := allocationHook(h, "ownership-durable"); e != nil {
		return e
	}
	if e := allocationWriteAt(alloc, allocationName(r.Attempt, "complete"), r); e != nil {
		return e
	}
	return allocationHook(h, "complete-durable")
}

// Active allocation intent is sufficient to clean a partial pair, but never unknown files.
// The journal, the jail and the retired record are below the pinned owner
// workspace ws (SEC-90 slice 5e).
func removePublicationAllocation(ctx context.Context, ws *os.File, p Profile, s PublicationRestoreSpec) error {
	states, alloc, e := readPublicationAllocations(ws, p, s)
	if e != nil {
		return e
	}
	if alloc != nil {
		defer alloc.Close()
	}
	if len(states) == 0 {
		return publicationImportPairAbsentAt(ws, p, s)
	}
	last := states[len(states)-1]
	fd, e := openRetainedJailAt(ws, s.Restore.OperationID)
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
	return allocationWriteAt(alloc, allocationName(last.Record.Attempt, "retired"), last.Record)
}
