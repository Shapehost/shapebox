//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// observeDamageSourcePair observes the source owner's retained disk pair for
// a damage diagnosis (CKP-10 S1, docs/design/checkpoint-damaged-recovery.md
// §2.1 and §2.3): each disk must be the regular file whose device and inode
// the source start's prepared ownership sealed, with one link, the runtime
// owner, mode 0600 and the manifest's size, and its full SHA-256 through the
// opened descriptor must equal the manifest's digest. It reads only; the
// status is an observation, never authority to boot from the pair.
func observeDamageSourcePair(ctx context.Context, p Profile, m checkpoint.Manifest) (root, data checkpoint.SourceDiskObservation, err error) {
	both := func(o checkpoint.SourceDiskObservation) (checkpoint.SourceDiskObservation, checkpoint.SourceDiskObservation, error) {
		return o, o, nil
	}
	prepared, e := readPersistentPrepared(p.Workspace, m.Source.StartOperationID)
	if e != nil {
		return both(damageSourceStatus(e))
	}
	if prepared.CommandSHA256 != m.Source.StartCommandSHA256 || prepared.BootID != m.Compatibility.HostBootID || prepared.RootSize != m.Artifacts.Root.Bytes || prepared.DataSize != m.Artifacts.Data.Bytes {
		return both(checkpoint.SourceDiskObservation{Status: checkpoint.SourceDiskDiffers})
	}
	jail, e := openRetainedJail(p.Workspace, prepared.OperationID)
	if e != nil {
		return both(damageSourceStatus(e))
	}
	defer unix.Close(jail)
	identity, _, e := ownershipObjectFD(jail)
	if e != nil {
		return both(damageSourceStatus(e))
	}
	if identity != prepared.Jail {
		return both(damageSourceStatus(ErrRecoveryRequired))
	}
	var pinned [2]*os.File
	var stats [2]unix.Stat_t
	out := []*checkpoint.SourceDiskObservation{&root, &data}
	disks := [...]struct {
		name     string
		sealed   ObjectIdentity
		artifact checkpoint.Artifact
	}{{"root.ext4", prepared.RootDisk, m.Artifacts.Root}, {"data.ext4", prepared.DataDisk, m.Artifacts.Data}}
	for i, disk := range disks {
		f, seal, e := openRetainedDisk(jail, disk.name, prepared.RuntimeUID, disk.artifact.Bytes)
		if e != nil {
			*out[i] = damageSourceStatus(e)
			continue
		}
		if seal.Device != disk.sealed.Device || seal.Inode != disk.sealed.Inode || seal.Bytes != disk.artifact.Bytes {
			f.Close()
			*out[i] = checkpoint.SourceDiskObservation{Status: checkpoint.SourceDiskDiffers}
			continue
		}
		// Bounded incremental hashing (S2, checkpoint.DamageHashFile): a
		// large disk is hashed across several bounded calls, each under
		// the lifecycle lock, never in one long one.
		var before, after unix.Stat_t
		digest, n := "", int64(0)
		if e = unix.Fstat(int(f.Fd()), &before); e == nil {
			digest, n, e = checkpoint.DamageHashFile(ctx, f, &before)
		}
		if e == nil && (unix.Fstat(int(f.Fd()), &after) != nil || after.Ino != before.Ino || after.Dev != before.Dev || after.Size != before.Size || after.Mtim != before.Mtim || after.Ctim != before.Ctim || n != seal.Bytes) {
			e = ErrRecoveryRequired
		}
		defer f.Close()
		if c := ctx.Err(); c != nil {
			return root, data, c
		}
		if errors.Is(e, checkpoint.ErrDamageHashIncomplete) {
			return root, data, e
		}
		switch {
		case e != nil:
			*out[i] = damageSourceStatus(e)
		case digest != disk.artifact.SHA256:
			*out[i] = checkpoint.SourceDiskObservation{Status: checkpoint.SourceDiskDiffers}
		default:
			pinned[i], stats[i] = f, after
			*out[i] = checkpoint.SourceDiskObservation{Status: checkpoint.SourceDiskMatches}
		}
	}
	// Hashing DATA takes time. Reopen the named jail and check each match
	// against its still-open file before crediting either disk.
	current, e := openRetainedJail(p.Workspace, prepared.OperationID)
	if e != nil {
		return both(damageSourceStatus(e))
	}
	defer unix.Close(current)
	identity, _, e = ownershipObjectFD(current)
	if e != nil {
		return both(damageSourceStatus(e))
	}
	if identity != prepared.Jail {
		return both(damageSourceStatus(ErrRecoveryRequired))
	}
	for i, f := range pinned {
		if f == nil {
			continue
		}
		named, seal, e := openRetainedDisk(current, disks[i].name, prepared.RuntimeUID, disks[i].artifact.Bytes)
		if e != nil {
			*out[i] = damageSourceStatus(e)
			continue
		}
		named.Close()
		var final unix.Stat_t
		if e := unix.Fstat(int(f.Fd()), &final); e != nil {
			*out[i] = damageSourceStatus(e)
		} else if seal.Device != uint64(final.Dev) || seal.Inode != final.Ino ||
			final.Uid != prepared.RuntimeUID || final.Gid != prepared.RuntimeGID || final.Mode&07777 != 0600 ||
			final.Mtim != stats[i].Mtim || final.Ctim != stats[i].Ctim || final.Size != stats[i].Size || final.Nlink != 1 {
			*out[i] = damageSourceStatus(ErrRecoveryRequired)
		}
	}
	return root, data, nil
}

// damageSourceStatus maps an open or read failure: absent is missing, a
// record or file that fails its identity or metadata checks differs, and an
// I/O failure is unreadable with its errno class.
func damageSourceStatus(e error) checkpoint.SourceDiskObservation {
	if errors.Is(e, unix.ENOENT) || os.IsNotExist(e) {
		return checkpoint.SourceDiskObservation{Status: checkpoint.SourceDiskMissing}
	}
	var n unix.Errno
	if errors.As(e, &n) && n != 0 && n != unix.ELOOP && n != unix.ENOTDIR && n != unix.EXDEV {
		return checkpoint.SourceDiskObservation{Status: checkpoint.SourceDiskUnreadable, Errno: int(n)}
	}
	return checkpoint.SourceDiskObservation{Status: checkpoint.SourceDiskDiffers}
}
