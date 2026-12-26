package serviceinstall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// The installer holds DATA, excludes namespace changes and independently
// authenticates the source descriptor, plan and installed helper. A failed
// stage leaves every created object in place for recovery.
func stageUpgradeRelease(ctx context.Context, opt, source *os.File, installed Plan, digest string, size int64, check func(context.Context) error, syncFile func(*os.File) error) (upgradeJournalStamp, error) {
	var zero upgradeJournalStamp
	if opt == nil || source == nil || !validHash(digest) || digest == installed.Agent.SHA256 ||
		size <= 0 || size > 512<<20 || check == nil || syncFile == nil || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(opt)
	defer runtime.KeepAlive(source)
	var src, base unix.Stat_t
	if unix.Fstat(int(source.Fd()), &src) != nil || src.Mode&unix.S_IFMT != unix.S_IFREG || src.Nlink != 1 ||
		src.Uid != 0 || src.Mode&0022 != 0 || src.Size != size || unix.Fstat(int(opt.Fd()), &base) != nil {
		return zero, ErrRecoveryRequired
	}
	owned := func() bool {
		var st unix.Stat_t
		return !upgradeReviewExpired(ctx) && check(ctx) == nil &&
			unix.Fstat(int(source.Fd()), &st) == nil && st.Mode == src.Mode && st.Uid == src.Uid && st.Gid == src.Gid && st.Nlink == 1 && interruptedStamp(st) == interruptedStamp(src) &&
			unix.Lstat(opt.Name(), &st) == nil && interruptedStamp(st) == interruptedStamp(base) && !upgradeReviewExpired(ctx)
	}
	if !owned() || streamUpgradeAgent(ctx, source, io.Discard, digest, size) != nil {
		return zero, ErrRecoveryRequired
	}
	pins, err := upgradeDestination(ctx, opt, installed, digest, true)
	if err != nil || !owned() {
		return zero, ErrRecoveryRequired
	}
	service, err := interruptedOpen(int(opt.Fd()), filepath.Base(releaseRoot), unix.O_DIRECTORY)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer unix.Close(service)
	parent, err := interruptedOpen(service, "releases", unix.O_DIRECTORY)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	releases := os.NewFile(uintptr(parent), "releases")
	defer releases.Close()
	// Reopen from the pinned root after every callback. Only our mkdir
	// can change the releases directory stamp.
	intact := func() bool {
		var st unix.Stat_t
		dir, err := interruptedOpen(int(opt.Fd()), filepath.Base(releaseRoot), unix.O_DIRECTORY)
		if err != nil {
			return false
		}
		defer unix.Close(dir)
		if unix.Fstat(dir, &st) != nil || interruptedStamp(st) != pins.parents[0] {
			return false
		}
		fd, err := interruptedOpen(dir, "releases", unix.O_DIRECTORY)
		if err != nil {
			return false
		}
		defer unix.Close(fd)
		if unix.Fstat(fd, &st) != nil || interruptedStamp(st) != pins.parents[1] ||
			unix.Fstat(parent, &st) != nil || interruptedStamp(st) != pins.parents[1] {
			return false
		}
		current, err := interruptedAgent(ctx, parent, installed.Agent.SHA256, false)
		return err == nil && current == pins.installed && !upgradeReviewExpired(ctx)
	}
	var st unix.Stat_t
	if !intact() || unix.Mkdirat(parent, digest, 0700) != nil || unix.Fstat(parent, &st) != nil {
		return zero, ErrRecoveryRequired
	}
	pins.parents[1] = interruptedStamp(st)
	fd, err := interruptedOpen(parent, digest, unix.O_DIRECTORY)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	dir := os.NewFile(uintptr(fd), digest)
	defer dir.Close()
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Gid != 0 ||
		dir.Chmod(0755) != nil || unix.Fstat(fd, &st) != nil {
		return zero, ErrRecoveryRequired
	}
	empty := interruptedStamp(st)
	if !owned() || !intact() || unix.Fstatat(parent, digest, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || interruptedStamp(st) != empty {
		return zero, ErrRecoveryRequired
	}
	agent, err := unix.Openat(fd, "node-agent", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	file := os.NewFile(uintptr(agent), "node-agent")
	var target [2]upgradeJournalStamp
	if unix.Fstat(fd, &st) != nil {
		file.Close()
		return zero, ErrRecoveryRequired
	}
	target[0] = interruptedStamp(st)
	var named unix.Stat_t
	if streamUpgradeAgent(ctx, source, file, digest, size) != nil || !owned() || !intact() ||
		unix.Fstatat(parent, digest, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || interruptedStamp(st) != target[0] ||
		unix.Fstat(agent, &st) != nil || st.Nlink != 1 || st.Size != size || st.Uid != 0 || st.Gid != 0 ||
		unix.Fstatat(fd, "node-agent", &named, unix.AT_SYMLINK_NOFOLLOW) != nil || interruptedStamp(named) != interruptedStamp(st) ||
		file.Chmod(0555) != nil || unix.Fstat(agent, &st) != nil {
		file.Close()
		return zero, ErrRecoveryRequired
	}
	target[1] = interruptedStamp(st)
	valid := func() bool {
		if !owned() || !intact() {
			return false
		}
		current, err := interruptedAgent(ctx, parent, digest, false)
		return err == nil && current == target && !upgradeReviewExpired(ctx)
	}
	synced := valid() && syncFile(file) == nil
	if file.Close() != nil || !synced || !valid() || syncFile(dir) != nil || !valid() || syncFile(releases) != nil || !valid() {
		return zero, ErrRecoveryRequired
	}
	verified, err := interruptedAgent(ctx, parent, digest, true)
	if err != nil || verified != target || !valid() {
		return zero, ErrRecoveryRequired
	}
	return target[1], nil
}

// Read from offset zero without consuming or repositioning the caller's file.
func streamUpgradeAgent(ctx context.Context, source *os.File, dst io.Writer, digest string, size int64) error {
	h := sha256.New()
	buf := make([]byte, 128<<10)
	for offset := int64(0); offset < size; {
		part := buf[:min(int64(len(buf)), size-offset)]
		if upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		n, err := source.ReadAt(part, offset)
		if err != nil || n != len(part) || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		if written, err := dst.Write(part); err != nil || written != n {
			return ErrRecoveryRequired
		}
		h.Write(part)
		offset += int64(n)
	}
	if hex.EncodeToString(h.Sum(nil)) != digest || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}
