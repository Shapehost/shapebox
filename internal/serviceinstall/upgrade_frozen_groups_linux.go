package serviceinstall

import (
	"context"
	"os"
	"runtime"
	"strconv"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

// inspectFrozenUpgradeLocked is read-only. The caller must own the freeze
// and DATA lock, pin the installed release directory and generation, and
// independently check stopped admission and the node's ControlGroup value.
// Never send a socket probe while the helper is frozen.
func inspectFrozenUpgradeLocked(ctx context.Context, root, releases *os.File, g hostruntime.HostGeneration, controls *hostruntime.ResourceEnvelope, helper upgradeHelperProcess, control string) error {
	if upgradeReviewExpired(ctx) || releases == nil || !g.ValidQualificationGeneration() ||
		controls == nil || !controls.Valid() || controls.NodeExecutableSHA256 != g.HelperSHA256 || g.ResourceEnvelope != nil && controls != g.ResourceEnvelope || g.HelperSHA256 != helper.digest ||
		!stoppedUpgradeRoot(root) {
		return ErrRecoveryRequired
	}
	defer runtime.KeepAlive(releases)
	groups := [7]hostruntime.ResourceCgroup(controls.Cgroups)
	inventory := func(ctx context.Context) error {
		var device unix.Stat_t
		if unix.Lstat("/dev/kvm", &device) != nil || device.Mode&unix.S_IFMT != unix.S_IFCHR {
			return ErrRecoveryRequired
		}
		proc, err := os.Open("/proc")
		if err != nil {
			return ErrRecoveryRequired
		}
		defer proc.Close()
		var fs unix.Statfs_t
		if unix.Fstatfs(int(proc.Fd()), &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
			return ErrRecoveryRequired
		}
		fd, err := interruptedOpen(int(proc.Fd()), strconv.Itoa(helper.pid)+"/task", unix.O_DIRECTORY)
		if err != nil {
			return ErrRecoveryRequired
		}
		tasks := os.NewFile(uintptr(fd), "task")
		defer tasks.Close()
		for pass := range 2 {
			current, err := observeUpgradeHelper(ctx, int(releases.Fd()), helper.pid, helper.digest)
			if err != nil || current != helper {
				return ErrRecoveryRequired
			}
			if pass == 0 && scanFrozenUpgradeTasks(ctx, tasks, helper, uint64(device.Rdev)) != nil {
				return ErrRecoveryRequired
			}
		}
		var again unix.Stat_t
		if unix.Lstat("/dev/kvm", &again) != nil || again.Dev != device.Dev || again.Ino != device.Ino || again.Rdev != device.Rdev || again.Mode != device.Mode {
			return ErrRecoveryRequired
		}
		return nil
	}
	if reviewFrozenUpgradeGroups(ctx, root, groups, g.CgroupDevice, g.CgroupInode, helper, control, inventory) != nil || !stoppedUpgradeRoot(root) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// The group order and limits come from a validated resource envelope.
func reviewFrozenUpgradeGroups(ctx context.Context, root *os.File, groups [7]hostruntime.ResourceCgroup, device, inode uint64, helper upgradeHelperProcess, control string, inventory func(context.Context) error) error {
	if upgradeReviewExpired(ctx) || root == nil || inventory == nil || !helper.pinned() || !validHash(helper.digest) || inode == 0 {
		return ErrRecoveryRequired
	}
	before, err := readUpgradeGroups(root, groups, device, helper.pid, control, true)
	if err != nil || before[2] != inode || upgradeReviewExpired(ctx) || inventory(ctx) != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	after, err := readUpgradeGroups(root, groups, device, helper.pid, control, true)
	if err != nil || after != before || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}
