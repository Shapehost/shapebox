//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01crash && !ins01rollback && !ins01fleet

package hostruntime

import (
	"os"

	"golang.org/x/sys/unix"
)

// INS01RebootFleet takes the same lease as a fresh helper on the disposable
// boot. Keep that open file description rather than dropping the lock between
// creation and pinning. An unexpected preexisting lease is a refusal.
func INS01RebootFleet(limits FleetLimits) (*FleetHandoff, error) {
	if os.Geteuid() != 0 || fleetIdentityRange(limits) != nil {
		return nil, ErrRecoveryRequired
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, fleetIdentityPath, &unix.OpenHow{
		Flags: unix.O_CREAT | unix.O_EXCL | unix.O_RDWR | unix.O_CLOEXEC | unix.O_NOFOLLOW, Mode: 0600, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	f := os.NewFile(uintptr(fd), fleetIdentityPath)
	stamp, ok := fleetLeaseStamp(fd)
	if !ok {
		f.Close()
		return nil, ErrRecoveryRequired
	}
	h := &FleetHandoff{file: f, limits: limits, stamp: stamp}
	h.self = h
	if !h.Intact() || h.ClaimFleet() != nil || !h.Intact() {
		h.Close()
		return nil, ErrRecoveryRequired
	}
	return h, nil
}
