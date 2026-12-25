package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

type upgradeDestinationStamps struct {
	parents   [2]upgradeJournalStamp
	installed [2]upgradeJournalStamp
}

// The caller independently pins and protects /opt (the parent of releaseRoot)
// for this offline review. A recorded stage already reserves its digest in
// replay. A crash before that record can leave even an empty directory here.
// Only ENOENT on the digest itself establishes absence, never on a parent.
func upgradeDestination(ctx context.Context, opt *os.File, installed Plan, digest string, verify bool) (upgradeDestinationStamps, error) {
	var stamps upgradeDestinationStamps
	size := installedUpgradeAgentSize(installed)
	if opt == nil || !validHash(digest) || digest == installed.Agent.SHA256 || size <= 0 || size > 512<<20 || upgradeReviewExpired(ctx) {
		return stamps, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(opt)
	var opened, named unix.Stat_t
	if unix.Fstat(int(opt.Fd()), &opened) != nil || unix.Lstat(opt.Name(), &named) != nil ||
		opened.Dev != named.Dev || opened.Ino != named.Ino || opened.Mode&unix.S_IFMT != unix.S_IFDIR ||
		opened.Uid != 0 || opened.Mode&0022 != 0 {
		return stamps, ErrRecoveryRequired
	}
	parent := int(opt.Fd())
	for i, name := range [...]string{filepath.Base(releaseRoot), "releases"} {
		fd, err := unix.Openat2(parent, name, &unix.OpenHow{
			Flags:   unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK,
			Resolve: drainResolve | unix.RESOLVE_NO_XDEV,
		})
		if err != nil {
			return stamps, ErrRecoveryRequired
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0755 || st.Uid != 0 || st.Gid != 0 {
			return stamps, ErrRecoveryRequired
		}
		stamps.parents[i] = interruptedStamp(st)
		parent = fd
	}
	agent, err := interruptedAgent(ctx, parent, installed.Agent.SHA256, verify)
	if err != nil || agent[1].Size != size || upgradeReviewExpired(ctx) {
		return stamps, ErrRecoveryRequired
	}
	stamps.installed = agent
	var target unix.Stat_t
	if unix.Fstatat(parent, digest, &target, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return stamps, ErrRecoveryRequired
	}
	return stamps, nil
}
