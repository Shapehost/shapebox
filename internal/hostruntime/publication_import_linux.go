//go:build linux

package hostruntime

import (
	"context"
	"github.com/ccycv/agents-cloud/internal/snapshotexport"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
)

type publicationPairOwnership struct {
	Root          retainedDiskSeal `json:"root"`
	Data          retainedDiskSeal `json:"data"`
	CommandSHA256 string           `json:"command_sha256"`
}

func allocatePublicationPair(ctx context.Context, p Profile, s PublicationRestoreSpec) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	jail, e := makeRestartJail(p, s.Restore.OperationID)
	if e != nil {
		return e
	}
	defer unix.Close(jail)
	seals := publicationPairOwnership{CommandSHA256: s.Restore.CommandSHA256}
	for i, name := range []string{"root.ext4", "data.ext4"} {
		disk := s.Source.Snapshot.Root
		if i == 1 {
			disk = s.Source.Snapshot.Data
		}
		fd, err := unix.Openat2(jail, name, &unix.OpenHow{Flags: unix.O_RDWR | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC, Mode: 0600, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
		if err != nil {
			return err
		}
		file := os.NewFile(uintptr(fd), name)
		err = file.Truncate(disk.Bytes)
		if err == nil {
			err = file.Chown(int(p.UID), int(p.GID))
		}
		if err == nil {
			err = file.Sync()
		}
		file.Close()
		if err != nil {
			return err
		}
		file, seal, err := openRetainedDisk(jail, name, p.UID, p.RuntimeShape().DiskMiB<<20)
		if err != nil {
			return err
		}
		file.Close()
		seal.SHA256 = disk.SHA256
		if i == 0 {
			seals.Root = seal
		} else {
			seals.Data = seal
		}
	}
	if e = unix.Fsync(jail); e != nil {
		return e
	}
	return snapshotWrite(p.Workspace, "publication-import-disks.json", seals)
}
func importOwnership(p Profile, s PublicationRestoreSpec) (publicationPairOwnership, error) {
	var seals publicationPairOwnership
	raw, e := readJournalMode(filepath.Join(p.Workspace, "publication-import-disks.json"), true)
	if e != nil || decode(raw, &seals) != nil || seals.CommandSHA256 != s.Restore.CommandSHA256 || seals.Root.Bytes != s.Source.Snapshot.Root.Bytes || seals.Root.SHA256 != s.Source.Snapshot.Root.SHA256 || seals.Data.Bytes != s.Source.Snapshot.Data.Bytes || seals.Data.SHA256 != s.Source.Snapshot.Data.SHA256 || seals.Root.Inode == 0 || seals.Data.Inode == 0 {
		return seals, ErrRecoveryRequired
	}
	return seals, nil
}
func writePublicationChunk(ctx context.Context, p Profile, s PublicationRestoreSpec, role string, index int64, payload []byte) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if (role != "root" && role != "data") || index < 0 {
		return ErrInvalid
	}
	seals, e := importOwnership(p, s)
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
func sealPublicationPair(ctx context.Context, p Profile, s PublicationRestoreSpec) error {
	expected, e := importOwnership(p, s)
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
