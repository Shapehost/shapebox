//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type checkpointCleanupFile struct {
	Name     string              `json:"name"`
	Object   ObjectIdentity      `json:"object"`
	Artifact checkpoint.Artifact `json:"artifact"`
	Mode     uint32              `json:"mode"`
}
type checkpointCleanupFiles struct {
	Version           int                     `json:"version"`
	RelativeDirectory string                  `json:"relative_directory"`
	Directory         ObjectIdentity          `json:"directory"`
	Files             []checkpointCleanupFile `json:"files"`
}

// Removal is authorized by a durable exact-inode plan before the first unlink.
// Missing files are accepted only on replay of that plan; aliases/substitutions
// and foreign entries retain the cleanup debt. No arbitrary path is accepted.
func checkpointRemoveArtifactFiles(ctx context.Context, p Profile, relative string, expected map[string]checkpoint.Artifact, mode uint32, removeDir bool) error {
	parts := strings.Split(relative, string(filepath.Separator))
	capture := len(parts) == 2 && parts[0] == "checkpoint-captures" && operationPattern.MatchString(parts[1])
	backing := len(parts) == 6 && parts[0] == "persistent-disks" && operationPattern.MatchString(parts[1]) && parts[2] == "jails" && parts[3] == "firecracker" && parts[4] == parts[1] && parts[5] == "root"
	if !capture && !backing {
		return ErrInvalid
	}

	if filepath.IsAbs(relative) || filepath.Clean(relative) != relative {
		return ErrInvalid
	}
	if e := trusted(p.Workspace, true); e != nil {
		return e
	}
	plans, e := checkpointDirectory(p.Workspace, "checkpoint-cleanup-files")
	if e != nil {
		return e
	}
	name := snapshotHash(relative) + ".json"
	planPath := filepath.Join(plans, name)
	var plan checkpointCleanupFiles
	raw, readErr := readJournalMode(planPath, true)
	replay := readErr == nil
	if replay {
		if decode(raw, &plan) != nil || plan.Version != 1 || plan.RelativeDirectory != relative || len(plan.Files) != len(expected) || !plan.Directory.Valid() {
			return ErrRecoveryRequired
		}
	} else if !os.IsNotExist(readErr) {
		return readErr
	}
	keys := make([]string, 0, len(expected))
	for n := range expected {
		keys = append(keys, n)
	}
	sort.Strings(keys)
	for i, n := range keys {
		if n != checkpoint.RootFileName && n != checkpoint.DataFileName && n != checkpoint.MemoryFileName && n != checkpoint.StateFileName && n != "checkpoint-memory.bin" && n != "checkpoint-state.bin" {
			return ErrInvalid
		}
		if replay && (plan.Files[i].Name != n || plan.Files[i].Artifact != expected[n] || plan.Files[i].Mode != mode || !plan.Files[i].Object.Valid()) {
			return ErrRecoveryRequired
		}
	}
	root, e := unix.Open(p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(root)
	dir, e := unix.Openat2(root, relative, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if e == unix.ENOENT && replay {
		if !removeDir {
			// The backing's runtime tree is removed only by removePersistentOwned,
			// whose replay fsyncs persistent-disks.
			return nil
		}
		// An earlier attempt removed the directory, but its parent barrier may
		// have failed or never run; a replay that reports success makes the
		// removal durable first.
		parentPath, _ := filepath.Split(relative)
		parent, e := unix.Openat2(root, filepath.Clean(parentPath), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
		if e != nil {
			return e
		}
		defer unix.Close(parent)
		return durableSyncDir(parent, "payload-dir-replay:"+filepath.Base(relative))
	}
	if e != nil {
		return e
	}
	defer unix.Close(dir)
	object, _, e := ownershipObjectFD(dir)
	if e != nil {
		return e
	}
	if replay && object != plan.Directory {
		return ErrRecoveryRequired
	}
	if !replay {
		plan = checkpointCleanupFiles{Version: 1, RelativeDirectory: relative, Directory: object}
	}
	for i, n := range keys {
		fd, err := unix.Openat2(dir, n, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
		if err == unix.ENOENT && replay {
			continue
		}
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(fd), n)
		obj, st, err := ownershipObjectFD(fd)
		if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != mode || st.Uid != 0 || st.Nlink != 1 || st.Size != expected[n].Bytes || (replay && obj != plan.Files[i].Object) {
			f.Close()
			return ErrRecoveryRequired
		}
		hash, err := hashRetained(ctx, f, retainedDiskSeal{Bytes: st.Size})
		f.Close()
		if err != nil || hash.SHA256 != expected[n].SHA256 {
			return ErrRecoveryRequired
		}
		if !replay {
			plan.Files = append(plan.Files, checkpointCleanupFile{Name: n, Object: obj, Artifact: expected[n], Mode: mode})
		}
	}
	if removeDir {
		dup, err := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(dup), "capture-inventory")
		names, err := f.Readdirnames(5)
		f.Close()
		if err != nil && err != io.EOF {
			return err
		}
		if len(names) > 4 {
			return ErrRecoveryRequired
		}
		for _, n := range names {
			if _, ok := expected[n]; !ok {
				return ErrRecoveryRequired
			}
		}
	}
	if !replay {
		if e = writeExclusive(plans, name, plan); e != nil {
			return e
		}
	}
	gone := false
	for _, file := range plan.Files {
		if e = ctx.Err(); e != nil {
			return e
		}
		var st unix.Stat_t
		e = unix.Fstatat(dir, file.Name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if e == unix.ENOENT {
			gone = true
			continue
		}
		if e != nil || uint64(st.Dev) != file.Object.Device || st.Ino != file.Object.Inode || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size != file.Artifact.Bytes {
			return ErrRecoveryRequired
		}
		if e = durableNamespace("unlink", "payload:"+file.Name, func() error { return unix.Unlinkat(dir, file.Name, 0) }); e != nil {
			return e
		}
		if e = durableSyncDir(dir, "payload-dir:"+file.Name); e != nil {
			return e
		}
	}
	// A file an earlier attempt unlinked may still lack its directory barrier
	// (the attempt failed at or before it). One barrier covers every such name.
	if gone {
		if e = durableSyncDir(dir, "payload-dir-replay"); e != nil {
			return e
		}
	}
	if removeDir {
		parentPath, base := filepath.Split(relative)
		parent, e := unix.Openat2(root, filepath.Clean(parentPath), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
		if e != nil {
			return e
		}
		defer unix.Close(parent)
		var st unix.Stat_t
		if e = unix.Fstatat(parent, base, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil || st.Ino != object.Inode || uint64(st.Dev) != object.Device {
			return ErrRecoveryRequired
		}
		if e = durableNamespace("rmdir", "payload:"+base, func() error { return unix.Unlinkat(parent, base, unix.AT_REMOVEDIR) }); e != nil {
			return e
		}
		return durableSyncDir(parent, "payload-dir:"+base)
	}
	return nil
}
func checkpointRemoveCapture(ctx context.Context, p Profile, m checkpoint.Manifest) error {
	return checkpointRemoveArtifactFiles(ctx, p, filepath.Join("checkpoint-captures", m.CheckpointID), map[string]checkpoint.Artifact{checkpoint.RootFileName: m.Artifacts.Root, checkpoint.DataFileName: m.Artifacts.Data, checkpoint.MemoryFileName: m.Artifacts.Memory, checkpoint.StateFileName: m.Artifacts.State}, 0600, true)
}
func checkpointRemoveBacking(ctx context.Context, p Profile, id string, m checkpoint.Manifest) error {
	if !operationPattern.MatchString(id) {
		return ErrInvalid
	}
	if e := persistentDeleteResourcesAbsent(id); e != nil {
		return e
	}
	return checkpointRemoveArtifactFiles(ctx, p, filepath.Join("persistent-disks", id, "jails", "firecracker", id, "root"), map[string]checkpoint.Artifact{"checkpoint-memory.bin": m.Artifacts.Memory, "checkpoint-state.bin": m.Artifacts.State}, 0444, false)
}
func checkpointRemoveRuntime(p Profile, id string) error {
	if e := persistentDeleteResourcesAbsent(id); e != nil {
		return e
	}
	prepared, e := readPersistentPrepared(p.Workspace, id)
	if e != nil {
		return e
	}
	work := filepath.Join(p.Workspace, "persistent-disks", id)
	if _, e = os.Lstat(work); os.IsNotExist(e) {
		return persistentDeletedAbsent(p.Workspace, id)
	} else if e != nil {
		return e
	}
	fd, e := openOwnershipPath(work, unix.O_RDONLY|unix.O_DIRECTORY)
	if e != nil {
		return e
	}
	obj, _, e := ownershipObjectFD(fd)
	unix.Close(fd)
	if e != nil || obj != prepared.Work {
		return ErrRecoveryRequired
	}
	jail, e := openRetainedJail(p.Workspace, id)
	if e == nil {
		defer unix.Close(jail)
		object, _, err := ownershipObjectFD(jail)
		if err != nil || object != prepared.Jail {
			return ErrRecoveryRequired
		}
		for i, n := range []string{"root.ext4", "data.ext4"} {
			var st unix.Stat_t
			err = unix.Fstatat(jail, n, &st, unix.AT_SYMLINK_NOFOLLOW)
			if err == unix.ENOENT {
				continue
			}
			want, size := prepared.RootDisk, prepared.RootSize
			if i == 1 {
				want, size = prepared.DataDisk, prepared.DataSize
			}
			if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != prepared.RuntimeUID || st.Gid != prepared.RuntimeGID || st.Ino != want.Inode || uint64(st.Dev) != want.Device || st.Size != size {
				return ErrRecoveryRequired
			}
		}
	} else if e != unix.ENOENT {
		return e
	}
	// removePersistentOwned retains its fixed inventory/type and mount safeguards.
	return removePersistentOwned(p.Workspace, id)
}
