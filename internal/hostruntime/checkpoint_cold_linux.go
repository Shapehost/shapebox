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
	root, err := unix.Open(sourceRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, err
	}
	defer unix.Close(root)
	dir, err := unix.Openat(root, m.CheckpointID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, err
	}
	defer unix.Close(dir)
	dest, err := makeRestartJail(p, c.Identity.OperationID)
	if err != nil {
		return out, err
	}
	defer unix.Close(dest)
	allocationDir := filepath.Join(p.Workspace, "checkpoint-cold-recovery")
	if err = recordColdDirectories(p, c); err != nil {
		return out, err
	}
	for i, item := range []struct {
		name     string
		artifact checkpoint.Artifact
	}{{checkpoint.RootFileName, m.Artifacts.Root}, {checkpoint.DataFileName, m.Artifacts.Data}} {
		if err = ctx.Err(); err != nil {
			return out, err
		}
		src, seal, e := openRetainedDisk(dir, item.name, 0, item.artifact.Bytes)
		if e != nil {
			return out, e
		}
		actual, e := hashRetained(ctx, src, seal)
		if e != nil || actual.Bytes != item.artifact.Bytes || actual.SHA256 != item.artifact.SHA256 {
			src.Close()
			return out, ErrRecoveryRequired
		}
		allocation := checkpointColdFileAllocation{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Version: 1, CommandSHA256: c.SHA256(), ProfileSHA256: profileHash(p), Name: item.name, Artifact: item.artifact}
		if e = writeExclusive(allocationDir, item.name+".create.json", allocation); e != nil {
			src.Close()
			return out, e
		}
		fd, e := unix.Openat(dest, item.name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if e != nil {
			src.Close()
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
			src.Close()
			f.Close()
			return out, e
		}
		e = checkpointColdDiskClone(fd, int(src.Fd()))
		src.Close()
		if e == nil {
			e = f.Chown(int(p.UID), int(p.GID))
		}
		if e == nil {
			e = f.Chmod(0600)
		}
		if e == nil {
			e = f.Sync()
		}
		f.Close()
		if e != nil {
			return out, e
		}
		copy, copySeal, e := openRetainedDisk(dest, item.name, p.UID, item.artifact.Bytes)
		if e != nil {
			return out, e
		}
		copySeal, e = hashRetained(ctx, copy, copySeal)
		copy.Close()
		if e != nil || copySeal.Bytes != item.artifact.Bytes || copySeal.SHA256 != item.artifact.SHA256 {
			return out, ErrRecoveryRequired
		}
		if i == 0 {
			out.Root = copySeal
		} else {
			out.Data = copySeal
		}
	}
	if err = unix.Fsync(dest); err != nil {
		return out, err
	}
	return out, syncDir(filepath.Join(p.Workspace, "persistent-disks"))
}
func verifyCheckpointColdDisks(ctx context.Context, p Profile, c CheckpointColdRecoveryCommand, seals checkpointColdDisks) error {
	fd, err := openRetainedJail(p.Workspace, c.Identity.OperationID)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for i, n := range []string{checkpoint.RootFileName, checkpoint.DataFileName} {
		expected := seals.Root
		if i == 1 {
			expected = seals.Data
		}
		f, seal, e := openRetainedDisk(fd, n, p.UID, p.RuntimeShape().DiskMiB<<20)
		if e != nil {
			return e
		}
		seal, e = hashRetained(ctx, f, seal)
		f.Close()
		if e != nil || seal != expected {
			return ErrRecoveryRequired
		}
	}
	return nil
}
