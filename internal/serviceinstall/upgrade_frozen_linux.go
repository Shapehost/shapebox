package serviceinstall

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// scanFrozenUpgradeTasks only checks the descriptor inventory. The caller must
// hold /proc/<helper PID>/task, supply the character device identity of /dev/kvm
// and verify helper identity, exclusive membership and the frozen hierarchy
// before and after the scan under the installer lock.
func scanFrozenUpgradeTasks(ctx context.Context, taskDir *os.File, helper upgradeHelperProcess, kvmRdev uint64) error {
	if upgradeReviewExpired(ctx) || taskDir == nil || !helper.pinned() || kvmRdev == 0 {
		return ErrRecoveryRequired
	}
	// A dup would share the caller's directory offset.
	fd, err := interruptedOpen(int(taskDir.Fd()), ".", unix.O_DIRECTORY)
	runtime.KeepAlive(taskDir)
	if err != nil {
		return ErrRecoveryRequired
	}
	tasks := os.NewFile(uintptr(fd), "task")
	defer tasks.Close()
	tids, err := journalNames(tasks, 512)
	if err != nil {
		return ErrRecoveryRequired
	}

	remaining := 16384
	leader := false
	for _, tid := range tids {
		id, err := strconv.ParseUint(tid, 10, 31)
		if upgradeReviewExpired(ctx) || err != nil || id == 0 || strconv.FormatUint(id, 10) != tid {
			return ErrRecoveryRequired
		}
		leader = leader || int(id) == helper.pid
		// CLONE_FILES can be unshared. Charge each table, even when shared.
		count, err := scanFrozenUpgradeFDs(ctx, fd, tid, kvmRdev, remaining)
		if err != nil {
			return ErrRecoveryRequired
		}
		remaining -= count
	}
	if !leader || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

func scanFrozenUpgradeFDs(ctx context.Context, parent int, tid string, kvmRdev uint64, remaining int) (int, error) {
	if remaining < 0 || upgradeReviewExpired(ctx) {
		return 0, ErrRecoveryRequired
	}
	task, err := interruptedOpen(parent, tid, unix.O_DIRECTORY)
	if err != nil {
		return 0, ErrRecoveryRequired
	}
	defer unix.Close(task)
	if !stoppedGroupValue(task, "cgroup", "0::"+helperMemoryCgroup+"/supervisor\n") {
		return 0, ErrRecoveryRequired
	}
	fd, err := interruptedOpen(task, "fd", unix.O_DIRECTORY)
	if err != nil {
		return 0, ErrRecoveryRequired
	}
	dir := os.NewFile(uintptr(fd), "fd")
	defer dir.Close()
	names, err := journalNames(dir, remaining)
	if err != nil {
		return 0, ErrRecoveryRequired
	}
	var buf [unix.PathMax]byte
	for _, name := range names {
		number, err := strconv.ParseUint(name, 10, 31)
		if upgradeReviewExpired(ctx) || err != nil || strconv.FormatUint(number, 10) != name {
			return 0, ErrRecoveryRequired
		}
		n, err := unix.Readlinkat(fd, name, buf[:])
		if err != nil || n <= 0 || n == len(buf) {
			return 0, ErrRecoveryRequired
		}
		target := string(buf[:n])
		if strings.Contains(target, "kvm-vm") || strings.Contains(target, "kvm-vcpu") {
			return 0, ErrRecoveryRequired
		}
		// Follow only this procfs magic link to catch alternate device names.
		var st unix.Stat_t
		if unix.Fstatat(fd, name, &st, 0) != nil || (st.Mode&unix.S_IFMT == unix.S_IFCHR && uint64(st.Rdev) == kvmRdev) {
			return 0, ErrRecoveryRequired
		}
	}
	return len(names), nil
}
