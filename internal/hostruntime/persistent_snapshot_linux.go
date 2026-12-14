//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
)

type snapshotPairSeal struct {
	Root           retainedDiskSeal `json:"root"`
	Data           retainedDiskSeal `json:"data"`
	ManifestSHA256 string           `json:"manifest_sha256"`
}

func snapshotSourceSeals(ctx context.Context, p Profile, st PersistentStatus) (retainedDiskSeal, retainedDiskSeal, error) {
	id := st.OperationID
	var z retainedDiskSeal
	owned, e := readPersistentPrepared(p.Workspace, id)
	if e != nil {
		return z, z, e
	}
	if owned.CommandSHA256 != st.CommandSHA256 || owned.ProfileSHA256 != profileHash(p) || owned.RuntimeProfileSHA256 != p.RuntimeShape().SHA256() || owned.RuntimeUID != p.UID || owned.RuntimeGID != p.GID {
		return z, z, ErrRecoveryRequired
	}
	jail, e := openRetainedJail(p.Workspace, id)
	if e != nil {
		return z, z, e
	}
	defer unix.Close(jail)
	obj, _, e := ownershipObjectFD(jail)
	if e != nil || obj != owned.Jail {
		return z, z, ErrRecoveryRequired
	}
	var seals [2]retainedDiskSeal
	for i, n := range []string{"root.ext4", "data.ext4"} {
		f, s, e := openRetainedDisk(jail, n, p.UID, p.RuntimeShape().DiskMiB<<20)
		if e != nil {
			return z, z, e
		}
		expected := owned.RootDisk
		size := owned.RootSize
		if i == 1 {
			expected = owned.DataDisk
			size = owned.DataSize
		}
		_, stat, statErr := ownershipObjectFD(int(f.Fd()))
		if statErr != nil || stat.Gid != p.GID || s.Device != expected.Device || s.Inode != expected.Inode || s.Bytes != size {
			f.Close()
			return z, z, ErrRecoveryRequired
		}
		if e = f.Sync(); e == nil {
			var clean FilesystemCleanEvidence
			clean, e = verifyOfflineExt4(f)
			want := st.Shutdown.RootFilesystem
			if i == 1 {
				want = st.Shutdown.DataFilesystem
			}
			if e == nil && (want == nil || clean != *want) {
				e = ErrRecoveryRequired
			}
		}
		if e == nil {
			s, e = hashRetained(ctx, f, s)
		}
		f.Close()
		if e != nil {
			return z, z, e
		}
		seals[i] = s
	}
	return seals[0], seals[1], nil
}
func snapshotOpenDir(dir, id string) (int, error) {
	if e := trusted(dir, true); e != nil {
		return -1, e
	}
	fd, e := unix.Open(filepath.Join(dir, id), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, e
	}
	_, s, e := ownershipObjectFD(fd)
	if e != nil || s.Uid != uint32(os.Geteuid()) || s.Mode&07777 != 0700 {
		unix.Close(fd)
		return -1, ErrRecoveryRequired
	}
	file := os.NewFile(uintptr(fd), "snapshot-directory")
	names, er := file.Readdirnames(5)
	// Duplicate before closing the enumerating handle, retaining only our fd.
	duplicate, dupErr := unix.Dup(fd)
	file.Close()
	if er != nil && er != io.EOF {
		if duplicate >= 0 {
			unix.Close(duplicate)
		}
		return -1, er
	}
	if dupErr != nil {
		return -1, dupErr
	}
	for _, name := range names {
		if name != "root.ext4" && name != "data.ext4" && name != "seals.json" {
			unix.Close(duplicate)
			return -1, ErrRecoveryRequired
		}
	}
	return duplicate, nil
}
func snapshotDisk(fd int, name string) (*os.File, retainedDiskSeal, error) {
	// Snapshot files are private root-owned immutable-by-policy 0600 objects.
	return openRetainedDisk(fd, name, uint32(os.Geteuid()), 1<<40)
}
func snapshotPair(ctx context.Context, dir string, r snapshotRecord) (snapshotPairSeal, error) {
	var out snapshotPairSeal
	fd, e := snapshotOpenDir(dir, r.Command.SnapshotID)
	if e != nil {
		return out, e
	}
	defer unix.Close(fd)
	for i, n := range []string{"root.ext4", "data.ext4"} {
		f, s, e := snapshotDisk(fd, n)
		if e != nil {
			return out, e
		}
		s, e = hashRetained(ctx, f, s)
		f.Close()
		if e != nil {
			return out, e
		}
		want := r.Manifest.Root
		if i == 1 {
			want = r.Manifest.Data
		}
		if s.Bytes != want.Bytes || s.SHA256 != want.SHA256 {
			return out, ErrRecoveryRequired
		}
		if i == 0 {
			out.Root = s
		} else {
			out.Data = s
		}
	}
	out.ManifestSHA256 = r.Manifest.SHA256()
	return out, nil
}
func verifySnapshotPair(ctx context.Context, dir string, r snapshotRecord) error {
	actual, e := snapshotPair(ctx, dir, r)
	if e != nil {
		return e
	}
	raw, e := readJournalMode(filepath.Join(dir, r.Command.SnapshotID, "seals.json"), true)
	var want snapshotPairSeal
	if e != nil || decode(raw, &want) != nil || actual != want {
		return ErrRecoveryRequired
	}
	return nil
}
func publishSnapshotPair(ctx context.Context, dir string, p Profile, r snapshotRecord) error {
	return publishSnapshotPairWithClone(ctx, dir, p, r, unix.IoctlFileClone)
}
func publishSnapshotPairWithClone(ctx context.Context, dir string, p Profile, r snapshotRecord, clone func(int, int) error) error {
	id := r.Command.SnapshotID
	path := filepath.Join(dir, id)
	if raw, e := readJournalMode(filepath.Join(path, "seals.json"), true); e == nil {
		var seals snapshotPairSeal
		if decode(raw, &seals) != nil {
			return ErrRecoveryRequired
		}
		return verifySnapshotPair(ctx, dir, r)
	} else if !os.IsNotExist(e) {
		return e
	}
	if e := os.Mkdir(path, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	if e := syncDir(dir); e != nil {
		return e
	}
	dest, e := snapshotOpenDir(dir, id)
	if e != nil {
		return e
	}
	defer unix.Close(dest)
	source, e := openRetainedJail(p.Workspace, r.Command.SourceStartOperationID)
	if e != nil {
		return e
	}
	defer unix.Close(source)
	for i, n := range []string{"root.ext4", "data.ext4"} {
		if e = ctx.Err(); e != nil {
			return e
		}
		src, s, e := openRetainedDisk(source, n, p.UID, p.RuntimeShape().DiskMiB<<20)
		if e != nil {
			return e
		}
		s, e = hashRetained(ctx, src, s)
		want := r.Root
		if i == 1 {
			want = r.Data
		}
		if e != nil || s != want {
			src.Close()
			return ErrRecoveryRequired
		}
		// A partial owned file is never overwritten. Replay verifies an already
		// completed clone; an interrupted partial clone remains explicitly uncertain.
		fd, e := unix.Openat(dest, n, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if e == unix.EEXIST {
			src.Close()
			old, seal, er := snapshotDisk(dest, n)
			if er != nil {
				return ErrRecoveryRequired
			}
			seal, er = hashRetained(ctx, old, seal)
			if er != nil || !sameDiskContents(seal, want) {
				old.Close()
				return ErrRecoveryRequired
			}
			// A prior clone may have completed just before its file sync.
			// Matching cached bytes and syncing the directory are insufficient.
			er = durableSyncFile(old, "snapshot-capture-replay:"+n)
			old.Close()
			if er != nil {
				return er
			}
			continue
		}
		if e != nil {
			src.Close()
			return e
		}
		out := os.NewFile(uintptr(fd), n)
		e = clone(fd, int(src.Fd()))
		src.Close()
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
	seals, e := snapshotPair(ctx, dir, r)
	if e != nil {
		return e
	}
	if e = snapshotWrite(path, "seals.json", seals); e != nil {
		return e
	}
	return verifySnapshotPair(ctx, dir, r)
}
func deleteSnapshotPair(ctx context.Context, dir string, r snapshotRecord) error {
	path := filepath.Join(dir, r.Command.SnapshotID)
	raw, e := readJournalMode(filepath.Join(path, "seals.json"), true)
	var seals snapshotPairSeal
	if e != nil || decode(raw, &seals) != nil || seals.ManifestSHA256 != r.Manifest.SHA256() {
		return ErrRecoveryRequired
	}
	fd, e := snapshotOpenDir(dir, r.Command.SnapshotID)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	for i, n := range []string{"root.ext4", "data.ext4"} {
		if e = ctx.Err(); e != nil {
			return e
		}
		f, s, e := snapshotDisk(fd, n)
		if errors.Is(e, unix.ENOENT) {
			continue
		}
		if e != nil {
			return e
		}
		s, e = hashRetained(ctx, f, s)
		f.Close()
		want := seals.Root
		if i == 1 {
			want = seals.Data
		}
		if e != nil || s != want {
			return ErrRecoveryRequired
		}
		if e = unix.Unlinkat(fd, n, 0); e != nil {
			return e
		}
		if e = unix.Fsync(fd); e != nil {
			return e
		}
	}
	return unix.Fsync(fd)
}

// verifyRestoredPairAt checks the restored pair in the jail below the pinned
// owner workspace ws against the restore's manifest (SEC-90 slice 5f).
func verifyRestoredPairAt(ctx context.Context, ws *os.File, p Profile, r snapshotRestoreRecord) error {
	root, data, e := sealRetainedPairAt(ctx, ws, p, r.Spec.OperationID)
	if e != nil {
		return e
	}
	if root.Bytes != r.Manifest.Root.Bytes || root.SHA256 != r.Manifest.Root.SHA256 || data.Bytes != r.Manifest.Data.Bytes || data.SHA256 != r.Manifest.Data.SHA256 {
		return ErrRecoveryRequired
	}
	return nil
}

// snapshotRestoreDiskClone reflinks one disk of the paired snapshot into the
// restore's jail. It is always unix.IoctlFileClone in the product; tests
// whose workspace has no reflink (tmpfs, overlayfs) substitute a byte copy
// to restore in fixtures, as for checkpointColdDiskClone
// (docs/testing/hostruntime-test-environment.md).
var snapshotRestoreDiskClone = unix.IoctlFileClone

// cloneSnapshotRestore clones the paired snapshot into the restore's jail,
// created below the pinned owner workspace ws (SEC-90 slice 5f), and checks
// the clone there.
func cloneSnapshotRestore(ctx context.Context, dir string, source snapshotRecord, ws *os.File, p Profile, r snapshotRestoreRecord) error {
	if e := verifySnapshotPair(ctx, dir, source); e != nil {
		return e
	}
	src, e := snapshotOpenDir(dir, source.Command.SnapshotID)
	if e != nil {
		return e
	}
	defer unix.Close(src)
	dest, e := makeRestartJailAt(ws, r.Spec.OperationID)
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
	if e = verifyRestoredPairAt(ctx, ws, p, r); e != nil {
		return e
	}
	return verifySnapshotPair(ctx, dir, source)
}

func snapshotDeletedPairAbsent(ctx context.Context, dir string, r snapshotRecord) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	fd, e := snapshotOpenDir(dir, r.Command.SnapshotID)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	raw, e := readJournalMode(filepath.Join(dir, r.Command.SnapshotID, "seals.json"), true)
	var seals snapshotPairSeal
	if e != nil || decode(raw, &seals) != nil || seals.ManifestSHA256 != r.Manifest.SHA256() || seals.Root.Bytes != r.Manifest.Root.Bytes || seals.Root.SHA256 != r.Manifest.Root.SHA256 || seals.Data.Bytes != r.Manifest.Data.Bytes || seals.Data.SHA256 != r.Manifest.Data.SHA256 {
		return ErrRecoveryRequired
	}
	for _, name := range []string{"root.ext4", "data.ext4"} {
		if e = ctx.Err(); e != nil {
			return e
		}
		var st unix.Stat_t
		e = unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if e != unix.ENOENT {
			return ErrRecoveryRequired
		}
	}
	return nil
}
