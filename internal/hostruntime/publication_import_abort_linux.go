//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strconv"
)

// publicationImportPairAbsentAt proves the pair's jail below the pinned owner
// workspace ws missing or empty (SEC-90 slice 5e).
func publicationImportPairAbsentAt(ws *os.File, p Profile, s PublicationRestoreSpec) error {
	fd, e := openRetainedJailAt(ws, s.Restore.OperationID)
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

// removePublicationImportPair removes the pair below the pinned owner
// workspace ws: the seals, the allocation journal and the jail are read below
// it (SEC-90 slice 5e).
func removePublicationImportPair(ctx context.Context, ws *os.File, p Profile, s PublicationRestoreSpec) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	raw, e := readJournalModeAt(ws, "publication-import-disks.json", true)
	if os.IsNotExist(e) {
		return removePublicationAllocation(ctx, ws, p, s)
	}
	if e != nil {
		return e
	}
	var seals publicationPairOwnership
	if decode(raw, &seals) != nil {
		return ErrRecoveryRequired
	}
	expected, e := importOwnershipAt(ws, s)
	if e != nil {
		return e
	}
	fd, e := openRetainedJailAt(ws, s.Restore.OperationID)
	if errors.Is(e, unix.ENOENT) {
		return nil
	}
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	states, alloc, e := readPublicationAllocations(ws, p, s)
	if e != nil {
		return e
	}
	if alloc != nil {
		alloc.Close()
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
	return publicationImportPairAbsentAt(ws, p, s)
}
