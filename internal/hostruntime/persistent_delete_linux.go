//go:build linux

package hostruntime

import (
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func persistentDeleteResourcesAbsent(id string) error {
	for _, p := range []string{filepath.Join(persistentCgroup, id), filepath.Join(legacyPersistentCgroup, id), filepath.Join("/run/netns", "ac-persistent-"+id)} {
		if _, e := os.Lstat(p); !os.IsNotExist(e) {
			return ErrRecoveryRequired
		}
	}
	return nil
}
func persistentDeletedAbsent(workspace, id string) error {
	if e := persistentDeleteResourcesAbsent(id); e != nil {
		return e
	}
	parent, e := unix.Open(filepath.Join(workspace, "persistent-disks"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e == unix.ENOENT {
		return nil
	}
	if e != nil {
		return e
	}
	defer unix.Close(parent)
	var st unix.Stat_t
	if e = unix.Fstatat(parent, id, &st, unix.AT_SYMLINK_NOFOLLOW); e != unix.ENOENT {
		return ErrRecoveryRequired
	}
	return durableSyncDir(parent, "persistent-absent:persistent-disks")
}

// Every unlink, rmdir and directory fsync below goes through the test-only
// durableHook seam (durable.go); with no hook installed each wrapper performs
// exactly the original system call, in the original order.
//
// Openat2 confines every opened directory to the retained workspace's mount.
// Entries are validated before unlinking, and again while removing. Symlinks,
// mounted trees, and unexpected jail contents are never followed or removed.
func deleteOpen(parent int, name string) (int, error) {
	return unix.Openat2(parent, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
}
func deleteAllowed(path string, mode uint32) bool {
	dirs := map[string]bool{"jails": true, "jails/firecracker": true}
	parts := strings.Split(path, "/")
	if len(parts) >= 3 && parts[0] == "jails" && parts[1] == "firecracker" && operationPattern.MatchString(parts[2]) {
		if len(parts) == 3 {
			return mode == unix.S_IFDIR
		}
		if parts[3] != "root" {
			return false
		}
		tail := strings.Join(parts[4:], "/")
		if tail == "" || tail == "dev" || tail == "dev/net" || tail == "run" {
			return mode == unix.S_IFDIR
		}
		switch tail {
		case "vmlinux", "initrd", "root.ext4", "data.ext4", "firecracker", "firecracker.pid":
			return mode == unix.S_IFREG
		case "api.socket", "vsock.sock", "vsock.sock_52":
			return mode == unix.S_IFSOCK
		case "dev/kvm", "dev/net/tun", "dev/urandom", "dev/userfaultfd":
			return mode == unix.S_IFCHR
		}
		return false
	}
	if dirs[path] {
		return mode == unix.S_IFDIR
	}
	return (path == "firecracker" || path == "jailer") && mode == unix.S_IFREG
}
func deleteWalk(fd int, prefix, id string, remove bool, budget *int) error {
	dup, e := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(dup), "retained")
	entries, e := f.ReadDir(129)
	f.Close()
	if e != nil && e != io.EOF {
		return e
	}
	if len(entries) > 128 {
		return ErrRecoveryRequired
	}
	for _, entry := range entries {
		*budget--
		if *budget < 0 {
			return ErrRecoveryRequired
		}
		name := entry.Name()
		path := name
		if prefix != "" {
			path = prefix + "/" + name
		}
		if prefix == "jails/firecracker" && name != id {
			return ErrRecoveryRequired
		}
		var st unix.Stat_t
		if e = unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
			return e
		}
		mode := st.Mode & unix.S_IFMT
		if !deleteAllowed(path, mode) {
			return fmt.Errorf("%w: unexpected retained entry %s", ErrRecoveryRequired, path)
		}
		if mode == unix.S_IFDIR {
			child, e := deleteOpen(fd, name)
			if e != nil {
				return e
			}
			e = deleteWalk(child, path, id, remove, budget)
			unix.Close(child)
			if e != nil {
				return e
			}
			if remove {
				if e = durableNamespace("rmdir", "persistent-delete:"+path, func() error { return unix.Unlinkat(fd, name, unix.AT_REMOVEDIR) }); e != nil {
					return e
				}
			}
		} else if remove {
			if e = durableNamespace("unlink", "persistent-delete:"+path, func() error { return unix.Unlinkat(fd, name, 0) }); e != nil {
				return e
			}
		}
	}
	if remove {
		return durableSyncDir(fd, "persistent-delete-dir:"+prefix)
	}
	return nil
}
func removePersistentOwned(workspace, id string) error {
	root, e := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(root)
	parent, e := deleteOpen(root, "persistent-disks")
	if e == unix.ENOENT {
		return nil
	}
	if e != nil {
		return e
	}
	defer unix.Close(parent)
	fd, e := deleteOpen(parent, id)
	if e == unix.ENOENT {
		return durableSyncDir(parent, "persistent-delete:persistent-disks")
	}
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil {
		return e
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
		return ErrRecoveryRequired
	}
	budget := 128
	if e = deleteWalk(fd, "", id, false, &budget); e != nil {
		return e
	}
	budget = 128
	if e = deleteWalk(fd, "", id, true, &budget); e != nil {
		return e
	}
	if e = durableNamespace("rmdir", "persistent-delete:"+id, func() error { return unix.Unlinkat(parent, id, unix.AT_REMOVEDIR) }); e != nil {
		return e
	}
	return durableSyncDir(parent, "persistent-delete:persistent-disks")
}
