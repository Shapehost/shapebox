//go:build linux

package hostruntime

import (
	"errors"

	"golang.org/x/sys/unix"
)

// openSuspendSourceJail opens the jail root of a suspend's source when this
// helper holds no session for it (a helper restart lost the owner: R4). The
// root is reached beneath the workspace descriptor by fixed names, each
// opened O_NOFOLLOW|O_DIRECTORY, never by following a link:
//
//	persistent-disks/<start>/jails/firecracker/<start>/root
//
// and, when it exists, it must be the directory the source's prepared
// ownership record pinned (device and inode). It returns -1 when the work tree
// or any directory under it does not exist (no jail output can remain), and
// refuses a link, a missing or foreign prepared record beside an existing
// jail, or a substituted directory.
func openSuspendSourceJail(p Profile, c SuspendCommand) (int, func(), error) {
	none := func() {}
	start := c.Source.StartOperationID
	if !operationPattern.MatchString(start) {
		return -1, none, ErrInvalid
	}
	fd, e := unix.Open(p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, none, ErrRecoveryRequired
	}
	for _, name := range []string{"persistent-disks", start, "jails", "firecracker", start, "root"} {
		next, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if errors.Is(e, unix.ENOENT) {
			return -1, none, nil
		}
		if e != nil {
			return -1, none, ErrRecoveryRequired
		}
		fd = next
	}
	fail := func() (int, func(), error) { unix.Close(fd); return -1, none, ErrRecoveryRequired }
	// A jail root exists: it must be the one the source's prepared ownership
	// record pinned.
	work, owners, e := ownershipDir(p.Workspace, false)
	if e != nil {
		return fail()
	}
	var prepared PersistentOwnership
	e = ownershipRead(owners, start+".prepared.json", &prepared)
	owners.Close()
	work.Close()
	if e != nil || prepared.Validate() != nil || prepared.OperationID != start || prepared.CommandSHA256 != c.Source.StartCommandSHA256 || prepared.RuntimeUID != p.UID || prepared.RuntimeGID != p.GID {
		return fail()
	}
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(st.Dev) != prepared.Jail.Device || st.Ino != prepared.Jail.Inode {
		return fail()
	}
	return fd, func() { unix.Close(fd) }, nil
}
