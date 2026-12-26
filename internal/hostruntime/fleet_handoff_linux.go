//go:build linux

package hostruntime

import (
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// FleetHandoff pins the running helper's existing identity lease across a
// service change. One synchronous installer owns it and must always Close it.
// A pin alone demonstrates neither ownership by a particular running helper
// nor authorization to start one. The installer checks those separately.
type FleetHandoff struct {
	self   *FleetHandoff
	file   *os.File
	limits FleetLimits
	stamp  fleetHandoffStamp
	held   bool
	lost   bool
}

type fleetHandoffStamp struct {
	mount, inode uint64
	group        uint32
	ctime, mtime unix.StatxTimestamp
}

func fleetLeaseStamp(fd int) (fleetHandoffStamp, bool) {
	var st unix.Statx_t
	const mask = unix.STATX_MNT_ID | unix.STATX_INO | unix.STATX_TYPE | unix.STATX_MODE |
		unix.STATX_UID | unix.STATX_GID | unix.STATX_SIZE | unix.STATX_NLINK | unix.STATX_CTIME | unix.STATX_MTIME
	// The installed root helper runs with Group=61002. A root operator
	// can also have created the lease before the service first started.
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, mask, &st) != nil || st.Mask&mask != mask ||
		st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || (st.Gid != 0 && st.Gid != 61002) || st.Nlink != 1 || st.Size != 0 ||
		st.Mnt_id == 0 || st.Ino == 0 {
		return fleetHandoffStamp{}, false
	}
	return fleetHandoffStamp{st.Mnt_id, st.Ino, st.Gid, st.Ctime, st.Mtime}, true
}

// Resolve /run afresh. Its contents can change during service stop and
// start, but the lease must never cross even a same-inode bind mount.
func openFleetLease(flags uint64) (int, fleetHandoffStamp, error) {
	dir, err := unix.Openat2(unix.AT_FDCWD, "/run", &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return -1, fleetHandoffStamp{}, ErrRecoveryRequired
	}
	defer unix.Close(dir)
	var parent unix.Statx_t
	const mask = unix.STATX_MNT_ID | unix.STATX_UID | unix.STATX_MODE
	if unix.Statx(dir, "", unix.AT_EMPTY_PATH, mask, &parent) != nil || parent.Mask&mask != mask ||
		parent.Uid != 0 || parent.Mode&0022 != 0 {
		return -1, fleetHandoffStamp{}, ErrRecoveryRequired
	}
	fd, err := unix.Openat2(dir, filepath.Base(fleetIdentityPath), &unix.OpenHow{
		Flags:   flags | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return -1, fleetHandoffStamp{}, ErrRecoveryRequired
	}
	stamp, ok := fleetLeaseStamp(fd)
	if !ok || stamp.mount != parent.Mnt_id {
		unix.Close(fd)
		return -1, fleetHandoffStamp{}, ErrRecoveryRequired
	}
	return fd, stamp, nil
}

// PinFleetHandoff never creates or takes the lease. Inspect the named object
// without opening a device, then keep one original descriptor through rollback.
func PinFleetHandoff(limits FleetLimits) (*FleetHandoff, error) {
	if !limits.Valid() || os.Geteuid() != 0 {
		return nil, ErrRecoveryRequired
	}
	named, stamp, err := openFleetLease(unix.O_PATH)
	if err != nil {
		return nil, err
	}
	defer unix.Close(named)
	fd, opened, err := openFleetLease(unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOCTTY)
	if err != nil {
		return nil, err
	}
	h := &FleetHandoff{file: os.NewFile(uintptr(fd), fleetIdentityPath), limits: limits, stamp: stamp}
	h.self = h
	if opened != stamp || !h.Intact() {
		h.file.Close()
		return nil, ErrRecoveryRequired
	}
	return h, nil
}

// Intact observes an existing claim without ever taking or upgrading a lock.
// A failed check permanently disqualifies this handoff.
func (h *FleetHandoff) Intact() bool {
	if h == nil || h.self != h || h.file == nil || h.lost {
		return false
	}
	h.lost = true
	defer runtime.KeepAlive(h.file)
	if h.held {
		if !fleetIdentityIntact(h.file, h.limits) {
			return false
		}
	} else if fleetIdentityRange(h.limits) != nil {
		return false
	}
	fd, named, err := openFleetLease(unix.O_PATH)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	opened, ok := fleetLeaseStamp(int(h.file.Fd()))
	h.lost = !ok || opened != h.stamp || named != h.stamp
	return !h.lost
}

// ClaimFleet follows an independently verified helper stop. A competing holder
// requires recovery, even when that holder subsequently exits.
func (h *FleetHandoff) ClaimFleet() error {
	if !h.Intact() {
		return ErrRecoveryRequired
	}
	h.lost = true
	if h.held {
		return ErrRecoveryRequired
	}
	fd := int(h.file.Fd())
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if err == unix.EWOULDBLOCK {
			return ErrBusy
		}
		return ErrRecoveryRequired
	}
	h.held, h.lost = true, false
	if !h.Intact() {
		return ErrRecoveryRequired
	}
	return nil
}

// Release immediately precedes the authorized start. Retain the pin so a
// subsequent verified stop can claim the same object during rollback.
func (h *FleetHandoff) Release() error {
	if !h.Intact() {
		return ErrRecoveryRequired
	}
	h.lost = true
	if !h.held || unix.Flock(int(h.file.Fd()), unix.LOCK_UN) != nil {
		return ErrRecoveryRequired
	}
	h.held, h.lost = false, false
	if !h.Intact() {
		return ErrRecoveryRequired
	}
	return nil
}

// Close always drops the original descriptor, including after a lost claim.
func (h *FleetHandoff) Close() error {
	if h == nil || h.self != h || h.file == nil {
		return ErrRecoveryRequired
	}
	ok := h.Intact()
	err := h.file.Close()
	h.file, h.lost = nil, true
	if !ok || err != nil {
		return ErrRecoveryRequired
	}
	return nil
}
