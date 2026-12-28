//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
)

type checkpointColdDisks struct {
	Root retainedDiskSeal `json:"root"`
	Data retainedDiskSeal `json:"data"`
}

// Only the authenticated disk pair is materialized. No memory/state pathname is
// passed to the ordinary boot backend and no snapshot load API is used.
// checkpointColdDiskClone reflinks one authenticated source disk into a cold
// target. It is always unix.IoctlFileClone in the product; tests whose
// workspace has no reflink (tmpfs, ext4) substitute a byte copy to prepare
// cold fixtures (docs/testing/hostruntime-test-environment.md).
var checkpointColdDiskClone = unix.IoctlFileClone

func prepareCheckpointColdDisks(ctx context.Context, p Profile, c CheckpointColdRecoveryCommand, sourceRoot string) (checkpointColdDisks, error) {
	var out checkpointColdDisks
	if err := ctx.Err(); err != nil {
		return out, err
	}
	m := c.Abort.Command.Resume.Manifest
	if err := trusted(sourceRoot, true); err != nil {
		return out, err
	}
	root, err := openOwnershipPath(sourceRoot, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return out, err
	}
	defer unix.Close(root)
	dir, err := deleteOpen(root, m.CheckpointID)
	if err != nil {
		return out, err
	}
	defer unix.Close(dir)
	// Pin the entire pair before creating either target. Never open DATA
	// for the first time after the root clone has already started.
	items := [...]struct {
		name     string
		artifact checkpoint.Artifact
	}{{checkpoint.RootFileName, m.Artifacts.Root}, {checkpoint.DataFileName, m.Artifacts.Data}}
	var sources, targets [2]coldDiskPin
	for i, item := range items {
		sources[i], err = pinColdDisk(ctx, dir, item.name, item.artifact, 0, nil, ObjectIdentity{})
		if err != nil {
			return out, err
		}
		defer sources[i].file.Close()
	}
	dest, err := makeRestartJail(p, c.Identity.OperationID)
	if err != nil {
		return out, err
	}
	defer unix.Close(dest)
	allocationDir := filepath.Join(p.Workspace, "checkpoint-cold-recovery")
	if err = recordColdDirectories(p, c); err != nil {
		return out, err
	}
	for i, item := range items {
		if err = ctx.Err(); err != nil {
			return out, err
		}
		src := sources[i]
		if !src.current(dir) {
			return out, ErrRecoveryRequired
		}
		allocation := checkpointColdFileAllocation{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Version: 1, CommandSHA256: c.SHA256(), ProfileSHA256: profileHash(p), Name: item.name, Artifact: item.artifact}
		if e := writeExclusive(allocationDir, item.name+".create.json", allocation); e != nil {
			return out, e
		}
		// The durable intent may have blocked. Check the source name
		// again before creating a target, including after a mount change.
		if !src.current(dir) {
			return out, ErrRecoveryRequired
		}
		fd, e := unix.Openat(dest, item.name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if e != nil {
			return out, e
		}
		f := os.NewFile(uintptr(fd), item.name)
		allocation.Object, _, e = ownershipObjectFD(fd)
		if e == nil {
			e = f.Sync()
		}
		if e == nil {
			e = unix.Fsync(dest)
		}
		if e == nil {
			e = writeExclusive(allocationDir, item.name+".created.json", allocation)
		}
		if e != nil {
			f.Close()
			return out, e
		}
		targets[i], e = clonePinnedColdDisk(ctx, p, dir, src, dest, f, allocation)
		f.Close()
		if e != nil {
			return out, e
		}
		defer targets[i].file.Close()
	}
	liveRoot, err := openOwnershipPath(sourceRoot, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return out, err
	}
	defer unix.Close(liveRoot)
	liveSource, err := deleteOpen(liveRoot, m.CheckpointID)
	if err != nil {
		return out, err
	}
	defer unix.Close(liveSource)
	liveDest, err := openRetainedJail(p.Workspace, c.Identity.OperationID)
	if err != nil {
		return out, err
	}
	defer unix.Close(liveDest)
	if !sameColdDirectory(root, liveRoot) || !sameColdDirectory(dir, liveSource) || !sameColdDirectory(dest, liveDest) {
		return out, ErrRecoveryRequired
	}
	for i := range items {
		if !sources[i].current(liveSource) || !targets[i].current(liveDest) {
			return out, ErrRecoveryRequired
		}
	}
	out.Root, out.Data = targets[0].seal, targets[1].seal
	if err = unix.Fsync(dest); err != nil {
		return out, err
	}
	return out, syncDir(filepath.Join(p.Workspace, "persistent-disks"))
}

func sameColdDirectory(a, b int) bool {
	first, _, e := ownershipObjectFD(a)
	second, _, err := ownershipObjectFD(b)
	return e == nil && err == nil && first == second
}

func verifyCheckpointColdDisks(ctx context.Context, p Profile, c CheckpointColdRecoveryCommand, seals checkpointColdDisks) error {
	plan, err := validateColdAllocation(p, c)
	if err != nil || len(plan.Files) != 2 {
		return ErrRecoveryRequired
	}
	fds, err := coldOpenDirectories(p, c.Identity.OperationID)
	if err != nil {
		return err
	}
	defer coldCloseDirectories(fds)
	for i, fd := range fds[1:] {
		obj, _, e := ownershipObjectFD(fd)
		if e != nil || obj != plan.Allocation.Directories[i] {
			return ErrRecoveryRequired
		}
	}
	jail := fds[len(fds)-1]
	var pins [2]coldDiskPin
	for i, expected := range []retainedDiskSeal{seals.Root, seals.Data} {
		file := plan.Files[i]
		if file.Artifact.Bytes > p.RuntimeShape().DiskMiB<<20 {
			return ErrRecoveryRequired
		}
		pins[i], err = pinColdDisk(ctx, jail, file.Name, file.Artifact, p.UID, &p.GID, file.Object)
		if err != nil {
			return err
		}
		defer pins[i].file.Close()
		if pins[i].seal != expected {
			return ErrRecoveryRequired
		}
	}
	// Rewalk from the workspace. A renamed directory can still hold
	// both pinned files while the launch path names different disks.
	live, err := coldOpenDirectories(p, c.Identity.OperationID)
	if err != nil {
		return err
	}
	defer coldCloseDirectories(live)
	for i, fd := range live {
		if !sameColdDirectory(fd, fds[i]) {
			return ErrRecoveryRequired
		}
	}
	current := live[len(live)-1]
	if !pins[0].current(current) || !pins[1].current(current) {
		return ErrRecoveryRequired
	}
	return ctx.Err()
}

// coldDiskPin keeps the hashed file open until its last use. Access time
// may change during reads. Content and metadata timestamps must not.
type coldDiskPin struct {
	file *os.File
	stat unix.Stat_t
	seal retainedDiskSeal
}

func pinColdDisk(ctx context.Context, dir int, name string, a checkpoint.Artifact, uid uint32, gid *uint32, expected ObjectIdentity) (coldDiskPin, error) {
	f, seal, err := openRetainedDisk(dir, name, uid, a.Bytes)
	if err != nil {
		return coldDiskPin{}, err
	}
	obj, st, err := ownershipObjectFD(int(f.Fd()))
	if err != nil || expected != (ObjectIdentity{}) && obj != expected || st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Uid != uid || gid != nil && st.Gid != *gid || st.Size != a.Bytes {
		f.Close()
		return coldDiskPin{}, ErrRecoveryRequired
	}
	seal, err = hashRetained(ctx, f, seal)
	pin := coldDiskPin{file: f, stat: st, seal: seal}
	if err != nil || seal.Bytes != a.Bytes || seal.SHA256 != a.SHA256 || !pin.current(dir) {
		f.Close()
		if ctx.Err() != nil {
			return coldDiskPin{}, ctx.Err()
		}
		return coldDiskPin{}, ErrRecoveryRequired
	}
	return pin, nil
}

func (pin coldDiskPin) current(dir int) bool {
	named, seal, err := openRetainedDisk(dir, pin.file.Name(), pin.stat.Uid, pin.seal.Bytes)
	if err != nil {
		return false
	}
	defer named.Close()
	var st unix.Stat_t
	return seal.Device == pin.seal.Device && seal.Inode == pin.seal.Inode && seal.Bytes == pin.seal.Bytes &&
		unix.Fstat(int(pin.file.Fd()), &st) == nil && st.Size == pin.stat.Size && st.Mtim == pin.stat.Mtim && st.Ctim == pin.stat.Ctim && st.Nlink == 1 && st.Mode == pin.stat.Mode && st.Uid == pin.stat.Uid && st.Gid == pin.stat.Gid
}

// The creation receipt is durable before this call. Recheck both names
// after that sync, and hold the original writable descriptor until the
// verified read descriptor pins the same allocation.
func clonePinnedColdDisk(ctx context.Context, p Profile, dir int, src coldDiskPin, dest int, f *os.File, a checkpointColdFileAllocation) (coldDiskPin, error) {
	var zero coldDiskPin
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if src.file.Name() != a.Name || src.seal.SHA256 != a.Artifact.SHA256 || src.seal.Bytes != a.Artifact.Bytes || !src.current(dir) {
		return zero, ErrRecoveryRequired
	}
	named, err := unix.Openat2(dest, a.Name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer unix.Close(named)
	live, _, err := ownershipObjectFD(named)
	if err != nil || live != a.Object {
		return zero, ErrRecoveryRequired
	}
	fd := int(f.Fd())
	held, st, err := ownershipObjectFD(fd)
	if err != nil || held != live || st.Size != 0 || st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Uid != a.UID || st.Gid != a.GID {
		return zero, ErrRecoveryRequired
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	if err = checkpointColdDiskClone(fd, int(src.file.Fd())); err != nil {
		return zero, err
	}
	if err = f.Chown(int(p.UID), int(p.GID)); err != nil {
		return zero, err
	}
	if err = f.Chmod(0600); err != nil {
		return zero, err
	}
	if err = f.Sync(); err != nil {
		return zero, err
	}
	return pinColdDisk(ctx, dest, a.Name, a.Artifact, p.UID, &p.GID, a.Object)
}
