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

func coldDiskComponents(id string) []string {
	return []string{"persistent-disks", id, "jails", "firecracker", id, "root"}
}
func coldOpenDirectories(p Profile, id string) ([]int, error) {
	root, e := unix.Open(p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	rootObject, _, e := ownershipObjectFD(root)
	if e != nil {
		unix.Close(root)
		return nil, e
	}
	fds := []int{root}
	for _, name := range coldDiskComponents(id) {
		next, e := unix.Openat(fds[len(fds)-1], name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			coldCloseDirectories(fds)
			return nil, e
		}
		fds = append(fds, next)
		var st unix.Stat_t
		if e = unix.Fstat(next, &st); e != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 || uint64(st.Dev) != rootObject.Device {
			coldCloseDirectories(fds)
			return nil, ErrRecoveryRequired
		}
	}
	return fds, nil
}
func coldCloseDirectories(fds []int) {
	for i := len(fds) - 1; i >= 0; i-- {
		unix.Close(fds[i])
	}
}
func recordColdDirectories(p Profile, c CheckpointColdRecoveryCommand) error {
	fds, e := coldOpenDirectories(p, c.Identity.OperationID)
	if e != nil {
		return e
	}
	defer coldCloseDirectories(fds)
	r := checkpointColdDirectoryAllocation{Version: 1, CommandSHA256: c.SHA256(), ProfileSHA256: profileHash(p)}
	for _, fd := range fds[1:] {
		object, _, e := ownershipObjectFD(fd)
		if e != nil {
			return e
		}
		r.Directories = append(r.Directories, object)
	}
	return writeExclusive(filepath.Join(p.Workspace, "checkpoint-cold-recovery"), "directories.json", r)
}

// coldDisposalPlan is published before unlink. The directory chain and each
// created inode must still match; only this exact plan permits missing-on-replay.

func coldNames(fd int) ([]string, error) {
	duplicate, e := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(duplicate), "cold directory")
	defer f.Close()
	names, e := f.Readdirnames(4)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(names) > 2 {
		return nil, ErrRecoveryRequired
	}
	return names, nil
}
func validateColdAllocation(p Profile, c CheckpointColdRecoveryCommand) (coldDisposalPlan, error) {
	return readColdAllocationMetadata(p.Workspace, c, profileHash(p))
}

func inspectColdDisposalFiles(p Profile, c CheckpointColdRecoveryCommand, plan coldDisposalPlan, replay bool) error {
	if plan.Version != 1 || plan.CommandSHA256 != c.SHA256() {
		return ErrRecoveryRequired
	}
	expected, e := validateColdAllocation(p, c)
	if e != nil || snapshotHash(expected) != snapshotHash(plan) {
		return ErrRecoveryRequired
	}
	fds, e := coldOpenDirectories(p, c.Identity.OperationID)
	if e != nil {
		if replay && errors.Is(e, unix.ENOENT) {
			return inspectColdPartialDirectories(p, c, plan)
		}
		return e
	}
	defer coldCloseDirectories(fds)
	components := coldDiskComponents(c.Identity.OperationID)
	for i, fd := range fds[1:] {
		object, _, e := ownershipObjectFD(fd)
		if e != nil || object != plan.Allocation.Directories[i] {
			return ErrRecoveryRequired
		}
		names, e := coldNames(fd)
		if e != nil {
			return e
		}
		if i < 5 {
			if len(names) != 1 || names[0] != components[i+1] {
				return ErrRecoveryRequired
			}
			continue
		}
		for _, n := range names {
			found := false
			for _, file := range plan.Files {
				if file.Name == n {
					found = true
				}
			}
			if !found {
				return ErrRecoveryRequired
			}
		}
	}
	for _, file := range plan.Files {
		fd, e := unix.Openat(fds[6], file.Name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if e == unix.ENOENT && replay {
			continue
		}
		if e != nil {
			return e
		}
		object, st, e := ownershipObjectFD(fd)
		unix.Close(fd)
		if e != nil || object != file.Object || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Nlink != 1 || !((st.Uid == file.UID && st.Gid == file.GID) || (st.Uid == p.UID && st.Gid == p.GID)) || st.Size < 0 || st.Size > file.Artifact.Bytes {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// Only a bottom-up removal prefix is accepted after the durable plan exists.
func inspectColdPartialDirectories(p Profile, c CheckpointColdRecoveryCommand, plan coldDisposalPlan) error {
	root, e := unix.Open(p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(root)
	fd := root
	owned := -1
	defer func() {
		if owned >= 0 {
			unix.Close(owned)
		}
	}()
	components := coldDiskComponents(c.Identity.OperationID)
	for i, name := range components {
		next, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e == unix.ENOENT {
			if i == 0 {
				return ErrRecoveryRequired
			}
			return nil
		}
		if e != nil {
			return e
		}
		object, st, e := ownershipObjectFD(next)
		if e != nil || object != plan.Allocation.Directories[i] || st.Mode&0777 != 0700 || st.Uid != uint32(os.Geteuid()) {
			unix.Close(next)
			return ErrRecoveryRequired
		}
		if owned >= 0 {
			unix.Close(owned)
		}
		owned = next
		fd = next
		names, e := coldNames(fd)
		if e != nil {
			return e
		}
		if i < 5 {
			for _, n := range names {
				if n != components[i+1] {
					return ErrRecoveryRequired
				}
			}
		} else if len(names) != 0 {
			return ErrRecoveryRequired
		}
	}
	return nil
}
func removeColdDisposalFiles(ctx context.Context, p Profile, c CheckpointColdRecoveryCommand) error {
	dir, e := checkpointDirectory(p.Workspace, "checkpoint-cold-disposal")
	if e != nil {
		return e
	}
	var plan coldDisposalPlan
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "plan.json"))
	replay := e == nil
	if replay {
		if decode(raw, &plan) != nil {
			return ErrRecoveryRequired
		}
	} else if !os.IsNotExist(e) {
		return e
	} else {
		plan, e = validateColdAllocation(p, c)
		if e != nil {
			return e
		}
		if e = inspectColdDisposalFiles(p, c, plan, false); e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		if e = writeExclusive(dir, "plan.json", plan); e != nil {
			return e
		}
	}
	if e = inspectColdDisposalFiles(p, c, plan, replay); e != nil {
		return e
	}
	// Open each parent independently, pinned to the plan, so a crash after any
	// unlink can resume without accepting a substituted directory or file.
	components := coldDiskComponents(c.Identity.OperationID)
	relative := filepath.Join(components...)
	for _, file := range plan.Files {
		if e = ctx.Err(); e != nil {
			return e
		}
		fd, e := openColdRelative(p.Workspace, relative)
		if e == unix.ENOENT {
			break
		}
		if e != nil {
			return e
		}
		object, _, err := ownershipObjectFD(fd)
		if err != nil || object != plan.Allocation.Directories[5] {
			unix.Close(fd)
			return ErrRecoveryRequired
		}
		fileFD, openErr := unix.Openat(fd, file.Name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if openErr == nil {
			obj, st, statErr := ownershipObjectFD(fileFD)
			unix.Close(fileFD)
			if statErr != nil || obj != file.Object || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || !((st.Uid == file.UID && st.Gid == file.GID) || (st.Uid == p.UID && st.Gid == p.GID)) {
				unix.Close(fd)
				return ErrRecoveryRequired
			}
		} else if openErr != unix.ENOENT {
			unix.Close(fd)
			return openErr
		}
		err = durableNamespace("unlink", "payload:"+file.Name, func() error { return unix.Unlinkat(fd, file.Name, 0) })
		if err == unix.ENOENT {
			err = nil
		}
		if err == nil {
			err = durableSyncDir(fd, "payload-dir:"+file.Name)
		}
		unix.Close(fd)
		if err != nil {
			return err
		}
	}
	// Keep the shared persistent-disks family root; remove only this owner.
	for i := 5; i >= 1; i-- {
		if e = ctx.Err(); e != nil {
			return e
		}
		parent, e := openColdRelative(p.Workspace, filepath.Join(components[:i]...))
		if e == unix.ENOENT {
			continue
		}
		if e != nil {
			return e
		}
		object, _, err := ownershipObjectFD(parent)
		if err != nil || object != plan.Allocation.Directories[i-1] {
			unix.Close(parent)
			return ErrRecoveryRequired
		}
		err = durableNamespace("rmdir", "payload:"+components[i], func() error { return unix.Unlinkat(parent, components[i], unix.AT_REMOVEDIR) })
		if err == unix.ENOENT {
			err = nil
		}
		if err == nil {
			err = durableSyncDir(parent, "payload-dir:"+components[i])
		}
		unix.Close(parent)
		if err != nil {
			return err
		}
	}
	return nil
}
func openColdRelative(workspace, relative string) (int, error) {
	root, e := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, e
	}
	defer unix.Close(root)
	return unix.Openat2(root, relative, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
}

func inspectColdTargetFiles(p Profile, c CheckpointColdRecoveryCommand, replay bool) error {
	path := filepath.Join(p.Workspace, "persistent-disks", c.Identity.OperationID)
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		// A missing owner is acceptable only before allocation, or after the pinned
		// removal plan exists. Allocation records without that plan stay held.
		if _, err := os.Lstat(filepath.Join(p.Workspace, "checkpoint-cold-recovery", "directories.json")); os.IsNotExist(err) {
			return nil
		}
		if !replay {
			return ErrRecoveryRequired
		}
	} else if e != nil {
		return e
	}
	if replay {
		raw, e := readCheckpointCleanupFile(filepath.Join(p.Workspace, "checkpoint-cold-disposal", "plan.json"))
		if e != nil {
			return e
		}
		var plan coldDisposalPlan
		if decode(raw, &plan) != nil {
			return ErrRecoveryRequired
		}
		return inspectColdDisposalFiles(p, c, plan, true)
	}
	plan, e := validateColdAllocation(p, c)
	if e != nil {
		return e
	}
	return inspectColdDisposalFiles(p, c, plan, false)
}
