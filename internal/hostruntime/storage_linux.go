//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
)

// A zero-length disk is not valid cleanup evidence, even before launch.
// Only a canceled operation that has not started writing may discard its
// exclusive placeholder. Keep the file open through identity verification
// and unlink under the existing workspace lock.
func cancelEmptyArtifact(out *os.File, cause error) error {
	dir, err := unix.Open(filepath.Dir(out.Name()), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return errors.Join(cause, ErrRecoveryRequired, err)
	}
	defer unix.Close(dir)
	name := filepath.Base(out.Name())
	var held, named unix.Stat_t
	if err = unix.Fstat(int(out.Fd()), &held); err != nil {
		return errors.Join(cause, ErrRecoveryRequired, err)
	}
	if err = unix.Fstatat(dir, name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return errors.Join(cause, ErrRecoveryRequired, err)
	}
	if held.Dev != named.Dev || held.Ino != named.Ino || named.Mode&unix.S_IFMT != unix.S_IFREG || named.Size != 0 || named.Nlink != 1 || named.Uid != uint32(os.Geteuid()) {
		return errors.Join(cause, ErrRecoveryRequired)
	}
	if err = unix.Unlinkat(dir, name, 0); err != nil {
		return errors.Join(cause, ErrRecoveryRequired, err)
	}
	if err = unix.Fsync(dir); err != nil {
		return errors.Join(cause, ErrRecoveryRequired, err)
	}
	return cause
}

func reflinkPinned(ctx context.Context, a Artifact, dest string, uid, gid uint32, clone func(int, int) error, limits ...int64) error {
	return reflinkPinnedTimed(ctx, a, dest, uid, gid, clone, nil, artifactRootVerify, limits...)
}

func reflinkPinnedTimed(ctx context.Context, a Artifact, dest string, uid, gid uint32, clone func(int, int) error, launch *launchStageTimer, verify artifactStep, limits ...int64) error {
	item := itemRoot
	if verify == artifactDataVerify {
		item = itemData
	}
	launch.artifact(artifactSetup, item)
	maximum, e := artifactBound(limits)
	if e != nil {
		return e
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	fd, e := unix.Open(a.Path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	src := os.NewFile(uintptr(fd), a.Path)
	defer src.Close()
	info, e := src.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maximum {
		return errors.New("invalid reflink source")
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	out, e := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer out.Close()
	// No full-copy fallback: a successful qualification must exercise FICLONE.
	if e = ctx.Err(); e != nil {
		return cancelEmptyArtifact(out, e)
	}
	launch.artifact(artifactClone, item)
	if e = ctx.Err(); e != nil {
		return cancelEmptyArtifact(out, e)
	}
	// A blocking ioctl or sync can outlive the launch deadline. Check the
	// budget on return before advancing the timer or starting more I/O.
	if e = clone(int(out.Fd()), int(src.Fd())); e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = syncLaunchClone(ctx, launch, item, out); e != nil {
		return e
	}
	launch.artifact(verify, item)
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = verifyArtifact(ctx, Artifact{Path: dest, SHA256: a.SHA256}, maximum); e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	launch.artifact(artifactSetup, item)
	if e = setArtifactOwnerAndMode(ctx, out, uid, gid, 0600); e != nil {
		return e
	}
	if e = syncLaunchClone(ctx, launch, item, out); e != nil {
		return e
	}
	if e = syncDir(filepath.Dir(dest)); e != nil {
		return e
	}
	return ctx.Err()
}

// A timer update can cross the deadline. Check both sides of each
// file sync, including the one after ownership and mode changes.
func syncLaunchClone(ctx context.Context, launch *launchStageTimer, item artifactItem, out *os.File) error {
	launch.artifact(artifactSync, item)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	return ctx.Err()
}

// The fleet and reflink probe share this minimum. Operation-specific
// admission also counts fresh directories and copies. These are lower
// bounds, not reservations: journals and other allocations can still fail.
const diskPairInodes = 2 // root and data, or the probe source and clone

func writableRuntimeXFS(fs unix.Statfs_t, inodes uint64) bool {
	// Reject missing or inconsistent counters, including the all-ones
	// sentinel, before using the available byte or inode counts.
	return fs.Type == unix.XFS_SUPER_MAGIC && fs.Flags&unix.ST_RDONLY == 0 &&
		fs.Bsize > 0 && fs.Bavail <= ^uint64(0)/uint64(fs.Bsize) &&
		fs.Files != ^uint64(0) && fs.Ffree <= fs.Files && fs.Ffree >= inodes
}

func probeStorage(ctx context.Context, work string) (*StorageEvidence, error) {
	evidence := &StorageEvidence{Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20}
	var fs unix.Statfs_t
	if e := unix.Statfs(work, &fs); e != nil {
		return evidence, e
	}
	if !writableRuntimeXFS(fs, diskPairInodes) {
		return evidence, errors.New("storage probe requires writable XFS with free inodes")
	}
	if e := ctx.Err(); e != nil {
		return evidence, e
	}
	original := bytes.Repeat([]byte{0x5a}, 1<<20)
	sourcePath := filepath.Join(work, "reflink-source")
	clonePath := filepath.Join(work, "reflink-clone")
	source, e := os.OpenFile(sourcePath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return evidence, e
	}
	defer source.Close()
	if _, e = source.Write(original); e != nil {
		return evidence, e
	}
	if e = source.Sync(); e != nil {
		return evidence, e
	}
	cloned, e := os.OpenFile(clonePath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return evidence, e
	}
	defer cloned.Close()
	if e = unix.IoctlFileClone(int(cloned.Fd()), int(source.Fd())); e != nil {
		return evidence, e
	}
	if e = cloned.Sync(); e != nil {
		return evidence, e
	}
	check := make([]byte, len(original))
	if _, e = cloned.ReadAt(check, 0); e != nil || !bytes.Equal(check, original) {
		return evidence, errors.New("reflink contents differ")
	}
	evidence.CloneVerified = true
	if _, e = source.WriteAt([]byte{0x11}, 0); e != nil {
		return evidence, e
	}
	if _, e = cloned.WriteAt([]byte{0x22}, int64(len(original)-1)); e != nil {
		return evidence, e
	}
	if e = source.Sync(); e != nil {
		return evidence, e
	}
	if e = cloned.Sync(); e != nil {
		return evidence, e
	}
	if e = source.Close(); e != nil {
		return evidence, e
	}
	if e = cloned.Close(); e != nil {
		return evidence, e
	}
	if e = syncDir(work); e != nil {
		return evidence, e
	}
	expectedSource := append([]byte(nil), original...)
	expectedSource[0] = 0x11
	expectedClone := append([]byte(nil), original...)
	expectedClone[len(original)-1] = 0x22
	a, e := os.ReadFile(sourcePath)
	if e != nil {
		return evidence, e
	}
	b, e := os.ReadFile(clonePath)
	if e != nil {
		return evidence, e
	}
	if !bytes.Equal(a, expectedSource) || !bytes.Equal(b, expectedClone) {
		return evidence, errors.New("cloned files are not independently writable")
	}
	evidence.IndependentWrites = true
	evidence.ReopenedVerified = true
	return evidence, ctx.Err()
}
