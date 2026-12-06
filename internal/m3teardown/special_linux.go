//go:build linux

package m3teardown

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// procRoot is the process table specialsIdle scans; tests keep the real one.
var procRoot = "/proc"

// specialsIdle proves that no process uses the admitted special files of one
// jail (jail is its host path, dirs the identities of every directory of the
// jail tree, files the admitted inodes with host paths):
//
//   - no process has its root or working directory on a jail directory (a
//     jailed VMM is chrooted into the jail root);
//   - no process holds an admitted character device open (every
//     /proc/<pid>/fd entry is stat'ed through the magic link, so the check
//     names the inode whatever mount namespace opened it);
//   - every admitted socket refuses a connection: a stream connect to it,
//     through an O_PATH handle on its directory (the host path is longer
//     than sun_path), must fail with ECONNREFUSED, which the kernel returns
//     only when no listening socket is bound to that inode. Success (a live
//     listener; the probe closes at once and sends nothing), EAGAIN (a full
//     listener backlog), EPROTOTYPE (a bound socket of another type) or any
//     other answer refuses.
//
// A bound socket that does not listen also answers ECONNREFUSED; its holder
// would be a process, which the teardown's process guard refuses (any
// runtime-UID process, any Firecracker or jailer executable).
func specialsIdle(jail string, dirs map[[2]uint64]bool, files []specialProbe) error {
	return specialsScan(jail, dirs, files, 0)
}

// specialsHeldOnlyBy is specialsIdle while the jail's own VMM still runs (the
// w3pp-e4 live VMM at plan): the process holder may have its root and working
// directory in the jail and hold its devices; every other process is checked
// as in specialsIdle. The sockets are not connect-probed: the live VMM
// listens on them, and a connect would reach its API. The idle probe, sockets
// included, runs at every inventory after r4's helper stop.
func specialsHeldOnlyBy(jail string, dirs map[[2]uint64]bool, files []specialProbe, holder int) error {
	if holder <= 1 {
		return fmt.Errorf("special file probe: invalid holder %d", holder)
	}
	return specialsScan(jail, dirs, files, holder)
}

func specialsScan(jail string, dirs map[[2]uint64]bool, files []specialProbe, holder int) error {
	devices := map[[2]uint64]string{}
	for _, f := range files {
		if f.kind == kindCharDevice {
			devices[[2]uint64{f.dev, f.ino}] = f.path
		}
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return err
	}
	for _, en := range entries {
		pid, err := strconv.Atoi(en.Name())
		if err != nil || pid <= 0 || (holder > 0 && pid == holder) {
			continue
		}
		base := filepath.Join(procRoot, en.Name())
		for _, l := range []string{"root", "cwd"} {
			st, err := statID(filepath.Join(base, l))
			if gone(err) {
				continue
			}
			if err != nil {
				return fmt.Errorf("special file probe: %s/%s: %w", base, l, err)
			}
			if dirs[st] {
				return fmt.Errorf("refusing: process %d has its %s inside the abandoned jail %s", pid, l, jail)
			}
		}
		fds, err := os.ReadDir(filepath.Join(base, "fd"))
		if gone(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("special file probe: %s/fd: %w", base, err)
		}
		for _, fd := range fds {
			st, err := statID(filepath.Join(base, "fd", fd.Name()))
			if gone(err) {
				continue
			}
			if err != nil {
				return fmt.Errorf("special file probe: %s/fd/%s: %w", base, fd.Name(), err)
			}
			if p, ok := devices[st]; ok {
				return fmt.Errorf("refusing: process %d holds the abandoned jail's device %s open", pid, p)
			}
		}
	}
	for _, f := range files {
		if f.kind != kindSocket || holder > 0 {
			continue
		}
		if err := socketRefuses(f); err != nil {
			return err
		}
	}
	return nil
}

// gone is a process (or descriptor) that ended during the scan.
func gone(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH)
}

func statID(path string) ([2]uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return [2]uint64{}, err
	}
	return [2]uint64{uint64(st.Dev), st.Ino}, nil
}

func socketRefuses(f specialProbe) error {
	dir, name := filepath.Dir(f.path), filepath.Base(f.path)
	dfd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	var st unix.Stat_t
	if err = unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || uint64(st.Dev) != f.dev || st.Ino != f.ino {
		return fmt.Errorf("refusing: the abandoned jail's socket %s was replaced", f.path)
	}
	s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	err = unix.Connect(s, &unix.SockaddrUnix{Name: fmt.Sprintf("/proc/self/fd/%d/%s", dfd, name)})
	switch {
	case err == nil:
		return fmt.Errorf("refusing: the abandoned jail's socket %s has a live listener", f.path)
	case errors.Is(err, unix.ECONNREFUSED):
		return nil
	}
	return fmt.Errorf("refusing: the abandoned jail's socket %s did not refuse a connection: %w", f.path, err)
}
