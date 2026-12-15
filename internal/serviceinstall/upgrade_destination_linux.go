package serviceinstall

import (
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// The caller independently pins and protects /opt (the parent of releaseRoot)
// for this offline review. A recorded stage already reserves its digest in
// replay. A crash before that record can leave even an empty directory here.
// Only ENOENT on the digest itself establishes absence, never on a parent.
func upgradeDestination(opt *os.File, digest string) ([2]upgradeJournalStamp, error) {
	var stamps [2]upgradeJournalStamp
	if opt == nil || !validHash(digest) {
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
		stamps[i] = upgradeJournalStamp{uint64(st.Dev), st.Ino, st.Ctim, st.Size}
		parent = fd
	}
	var target unix.Stat_t
	if unix.Fstatat(parent, digest, &target, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return stamps, ErrRecoveryRequired
	}
	return stamps, nil
}
