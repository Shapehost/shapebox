//go:build linux

package hostruntime

import (
	"fmt"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
	"os"
	"runtime"
	"strings"
)

func fleetHostCapacity(workspace string, active, retained int64) error {
	return fleetHostResourceCapacity(workspace, active*768, retained*768)
}
func fleetHostResourceCapacity(workspace string, memoryMiB, diskMiB int64) error {
	b, e := os.ReadFile("/proc/meminfo")
	if e != nil {
		return e
	}
	var available int64
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			if _, e = fmt.Sscanf(line, "MemAvailable: %d kB", &available); e != nil {
				return e
			}
		}
	}
	// Conservatively cover all reservations even when existing resident pages are
	// already subtracted from MemAvailable; guest lazy allocation cannot overcommit.
	if available < (memoryMiB+256)*1024 {
		return ErrBusy
	}
	var st unix.Statfs_t
	if e = unix.Statfs(workspace, &st); e != nil {
		return e
	}
	return fleetDiskCapacity(st, diskMiB)
}

func fleetDiskCapacity(st unix.Statfs_t, diskMiB int64) error {
	if !writableRuntimeXFS(st, diskPairInodes) || st.Bavail*uint64(st.Bsize) < uint64(diskMiB+768)<<20 {
		return ErrBusy
	}
	return nil
}

const fleetIdentityPath = "/run/shapebox-fleet-identity.lock"

func fleetIdentityRange(l FleetLimits) error {
	for _, spec := range []struct {
		path string
		base uint32
	}{{"/etc/passwd", l.UIDBase}, {"/etc/group", l.GIDBase}} {
		raw, e := os.ReadFile(spec.path)
		if e != nil {
			return e
		}
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) < 3 {
				continue
			}
			var id uint32
			if _, e = fmt.Sscanf(fields[2], "%d", &id); e != nil {
				return ErrRecoveryRequired
			}
			if id >= spec.base && id < spec.base+1024 {
				return ErrProfileConflict
			}
		}
	}
	return nil
}

func fleetIdentityIntact(f *os.File, limits FleetLimits) bool {
	if f == nil || fleetIdentityRange(limits) != nil {
		return false
	}
	defer runtime.KeepAlive(f)
	fd := int(f.Fd())
	var held, named unix.Stat_t
	return unix.Fstat(fd, &held) == nil && held.Mode == unix.S_IFREG|0600 && held.Uid == uint32(os.Geteuid()) &&
		held.Nlink == 1 && held.Size == 0 && unix.Lstat(fleetIdentityPath, &named) == nil &&
		held.Dev == named.Dev && held.Ino == named.Ino && fsidentity.ExclusiveFlockHeld(fd, held.Ino)
}

func fleetIdentityLock(l FleetLimits) (*os.File, error) {
	if err := fleetIdentityRange(l); err != nil {
		return nil, err
	}
	fd, e := unix.Open(fleetIdentityPath, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "fleet identity lease")
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !ownedByCurrentUser(st) {
		f.Close()
		return nil, ErrRecoveryRequired
	}
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		f.Close()
		return nil, ErrBusy
	}
	return f, nil
}
