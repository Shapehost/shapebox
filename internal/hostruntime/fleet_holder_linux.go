//go:build linux

package hostruntime

import (
	"context"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// HeldBy samples an unclaimed pin. The installer brackets this call with
// checks of the systemd invocation, start ticks, executable and credentials.
// A pidfd detects exit during the scan but cannot rule out exec or guarantee
// uninterrupted ownership. Never duplicate a helper fd and prolong its lease.
func (h *FleetHandoff) HeldBy(ctx context.Context, pid int) bool {
	if !h.Intact() {
		return false
	}
	h.lost = true
	if h.held || ctx == nil || ctx.Err() != nil || pid <= 1 || pid > 1<<31-1 {
		return false
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return false
	}
	defer unix.Close(pidfd)
	if exited, err := pidfdExited(pidfd, nil); err != nil || exited {
		return false
	}
	if !h.scanFleetHolder(ctx, pid) {
		return false
	}
	h.lost = false
	if !h.Intact() {
		return false
	}
	exited, err := pidfdExited(pidfd, nil)
	h.lost = err != nil || exited || ctx.Err() != nil
	return !h.lost
}

func (h *FleetHandoff) scanFleetHolder(ctx context.Context, pid int) bool {
	proc, err := unix.Open("/proc", unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_PATH, 0)
	if err != nil {
		return false
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if unix.Fstatfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return false
	}
	const resolve = unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV | unix.RESOLVE_BENEATH
	task, err := unix.Openat2(proc, strconv.Itoa(pid), &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: resolve,
	})
	if err != nil {
		return false
	}
	defer unix.Close(task)
	dir, err := unix.Openat2(task, "fd", &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: resolve,
	})
	if err != nil {
		return false
	}
	fds := os.NewFile(uintptr(dir), "helper descriptors")
	defer fds.Close()
	const limit = 16384
	names, err := fds.Readdirnames(limit + 1)
	if err != nil || len(names) == 0 || len(names) > limit {
		return false
	}
	candidate, ok := fleetHolderFD(ctx, dir, names)
	if !ok {
		return false
	}
	defer runtime.KeepAlive(h.file)
	var lease unix.Statx_t
	const mask = unix.STATX_MNT_ID | unix.STATX_INO
	if unix.Statx(int(h.file.Fd()), "", unix.AT_EMPTY_PATH, mask, &lease) != nil ||
		lease.Mask&mask != mask || lease.Mnt_id != h.stamp.mount || lease.Ino != h.stamp.inode {
		return false
	}
	// Follow only this procfs magic link for metadata. Opening it normally
	// would create a different open file description from the lock owner.
	matches := func() bool {
		var st unix.Statx_t
		return unix.Statx(dir, candidate, 0, mask, &st) == nil && st.Mask&mask == mask &&
			st.Mnt_id == lease.Mnt_id && st.Ino == lease.Ino &&
			st.Dev_major == lease.Dev_major && st.Dev_minor == lease.Dev_minor
	}
	if !matches() {
		return false
	}
	fd, err := unix.Openat2(task, "fdinfo/"+candidate, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: resolve,
	})
	if err != nil {
		return false
	}
	info := os.NewFile(uintptr(fd), "helper lease fdinfo")
	defer info.Close()
	raw, err := io.ReadAll(io.LimitReader(info, fleetInfoLimit+1))
	return err == nil && fleetHolderInfo(raw, pid, lease.Mnt_id, lease.Ino, lease.Dev_major, lease.Dev_minor) &&
		matches() && ctx.Err() == nil
}

const fleetInfoLimit = 4096

// /proc/locks alone can name the original acquirer after its descriptor
// has been passed elsewhere. Require the granted record on this fd itself.
func fleetHolderInfo(raw []byte, pid int, mount, inode uint64, major, minor uint32) bool {
	if pid <= 1 || pid > 1<<31-1 || inode == 0 || mount == 0 || len(raw) == 0 ||
		len(raw) > fleetInfoLimit || raw[len(raw)-1] != '\n' {
		return false
	}
	var seenMount, seenInode, seenLock bool
	for line := range strings.Lines(string(raw)) {
		f := strings.Fields(line)
		if len(f) < 2 {
			return false
		}
		switch f[0] {
		case "mnt_id:":
			if seenMount || len(f) != 2 || f[1] != strconv.FormatUint(mount, 10) {
				return false
			}
			seenMount = true
		case "ino:":
			if seenInode || len(f) != 2 || f[1] != strconv.FormatUint(inode, 10) {
				return false
			}
			seenInode = true
		case "lock:":
			if seenLock || len(f) != 9 || f[2] != "FLOCK" || f[3] != "ADVISORY" || f[4] != "WRITE" ||
				f[5] != strconv.Itoa(pid) || f[7] != "0" || f[8] != "EOF" {
				return false
			}
			seq, err := strconv.ParseUint(strings.TrimSuffix(f[1], ":"), 10, 32)
			dev := strings.Split(f[6], ":")
			if err != nil || seq == 0 || f[1] != strconv.FormatUint(seq, 10)+":" ||
				len(dev) != 3 || dev[2] != strconv.FormatUint(inode, 10) {
				return false
			}
			maj, e1 := strconv.ParseUint(dev[0], 16, 32)
			min, e2 := strconv.ParseUint(dev[1], 16, 32)
			if e1 != nil || e2 != nil || maj != uint64(major) || min != uint64(minor) {
				return false
			}
			seenLock = true
		case "pos:", "flags:":
			if len(f) != 2 {
				return false
			}
		default:
			return false
		}
	}
	return seenMount && seenInode && seenLock
}

func fleetHolderFD(ctx context.Context, dir int, names []string) (string, bool) {
	// Select only the canonical lease. Do not follow unrelated descriptors
	// to devices, sockets or remote filesystems. Refuse ambiguous copies.
	var candidate string
	var buf [len(fleetIdentityPath) + 1]byte
	for _, name := range names {
		n, err := strconv.ParseUint(name, 10, 31)
		if ctx.Err() != nil || err != nil || strconv.FormatUint(n, 10) != name {
			return "", false
		}
		size, err := unix.Readlinkat(dir, name, buf[:])
		// An unrelated descriptor may close after enumeration. A vanished
		// lease still fails the required match and subsequent stat checks.
		if err == unix.ENOENT {
			continue
		}
		if err != nil {
			return "", false
		}
		if size == len(fleetIdentityPath) && string(buf[:size]) == fleetIdentityPath {
			if candidate != "" {
				return "", false
			}
			candidate = name
		}
	}
	if candidate == "" || ctx.Err() != nil {
		return "", false
	}
	return candidate, true
}
