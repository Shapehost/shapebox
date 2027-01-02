//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// ClaimRebootFleet creates and claims the fresh boot's host-global lease.
// The recovery supervisor must retain its independently verified historical
// authority, disabled never-started units and installation locks through check
// and the returned handoff's lifetime. This claim does not authorize a start.
// An existing lease or any lost check requires recovery; no path is removed.
func ClaimRebootFleet(ctx context.Context, limits FleetLimits, previousBoot, currentBoot string, check func(context.Context) error) (*FleetHandoff, error) {
	if os.Geteuid() != 0 || !rebootFleetReady(ctx, limits, previousBoot, currentBoot, check) || fleetIdentityRange(limits) != nil {
		return nil, ErrRecoveryRequired
	}
	// Validate the parent before creating anything. Keep the created open
	// description through ClaimFleet; reopening would lose the creation pin.
	dir, err := unix.Openat2(unix.AT_FDCWD, "/run", &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer unix.Close(dir)
	var parent unix.Statx_t
	const mask = unix.STATX_MNT_ID | unix.STATX_UID | unix.STATX_MODE
	if unix.Statx(dir, "", unix.AT_EMPTY_PATH, mask, &parent) != nil || parent.Mask&mask != mask ||
		parent.Uid != 0 || parent.Mode&0022 != 0 || parent.Mnt_id == 0 || ctx.Err() != nil {
		return nil, ErrRecoveryRequired
	}
	fd, err := unix.Openat2(dir, filepath.Base(fleetIdentityPath), &unix.OpenHow{
		Flags: unix.O_CREAT | unix.O_EXCL | unix.O_RDWR | unix.O_CLOEXEC | unix.O_NOFOLLOW, Mode: 0600,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	f := os.NewFile(uintptr(fd), fleetIdentityPath)
	stamp, ok := fleetLeaseStamp(fd)
	if !ok || stamp.mount != parent.Mnt_id {
		f.Close()
		return nil, ErrRecoveryRequired
	}
	h := &FleetHandoff{file: f, limits: limits, stamp: stamp}
	h.self = h
	if !h.Intact() || h.ClaimFleet() != nil ||
		!rebootFleetReady(ctx, limits, previousBoot, currentBoot, check) || !h.Intact() {
		h.Close()
		return nil, ErrRecoveryRequired
	}
	return h, nil
}

// The caller's guard is an independent live observation, not a supplied true
// flag. Observe the actual boot on both sides and require a bounded lifetime.
func rebootFleetReady(ctx context.Context, limits FleetLimits, previousBoot, currentBoot string, check func(context.Context) error) bool {
	if ctx == nil || check == nil || ctx.Err() != nil || !limits.Valid() ||
		!bootIDPattern.MatchString(previousBoot) || !bootIDPattern.MatchString(currentBoot) || previousBoot == currentBoot ||
		previousBoot == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	deadline, bounded := ctx.Deadline()
	if !bounded || !time.Now().Before(deadline) {
		return false
	}
	boot, err := unspawnedBootID()
	if err != nil || boot != currentBoot || check(ctx) != nil || ctx.Err() != nil || !time.Now().Before(deadline) {
		return false
	}
	boot, err = unspawnedBootID()
	return err == nil && boot == currentBoot && ctx.Err() == nil && time.Now().Before(deadline)
}
