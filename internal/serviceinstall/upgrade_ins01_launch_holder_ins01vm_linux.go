//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Inspect the original holder. Do not duplicate its open file description
// or take a competing lock. The caller retains the authenticated pidfd for
// the whole check, including the final read after the protected operation.
type ins01HeldLock struct {
	pid, fd  int
	dev, ino uint64
	mode     uint32
}

func (l ins01HeldLock) matches(raw string) bool {
	if l.pid <= 1 || l.fd < 3 || l.fd >= 65536 || l.ino == 0 || len(raw) > 16384 {
		return false
	}
	found := false
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "lock:" {
			continue
		}
		if found || len(f) != 9 || f[2] != "FLOCK" || f[3] != "ADVISORY" || f[4] != "WRITE" || f[5] != strconv.Itoa(l.pid) || f[7] != "0" || f[8] != "EOF" {
			return false
		}
		nums := strings.Split(f[6], ":")
		if len(nums) != 3 || nums[2] != strconv.FormatUint(l.ino, 10) {
			return false
		}
		major, e1 := strconv.ParseUint(nums[0], 16, 32)
		minor, e2 := strconv.ParseUint(nums[1], 16, 32)
		if e1 != nil || e2 != nil || major != uint64(unix.Major(l.dev)) || minor != uint64(unix.Minor(l.dev)) {
			return false
		}
		found = true
	}
	return found
}

func (l ins01HeldLock) held(ctx context.Context) bool {
	return l.heldAs(ctx, false)
}

func (l ins01HeldLock) heldAs(ctx context.Context, agent bool) bool {
	if upgradeReviewExpired(ctx) || l.pid <= 1 || l.fd < 3 || l.fd >= 65536 || l.ino == 0 ||
		(l.mode != unix.S_IFREG|0600 && l.mode != unix.S_IFDIR|0700) {
		return false
	}
	base := "/proc/" + strconv.Itoa(l.pid)
	n := strconv.Itoa(l.fd)
	exact := func() bool {
		var st unix.Stat_t
		if unix.Stat(base+"/fd/"+n, &st) != nil || st.Dev != l.dev || st.Ino != l.ino || st.Mode != l.mode || st.Nlink == 0 {
			return false
		}
		if agent {
			return validUpgradeAgentLock(st)
		}
		return st.Uid == 0 && st.Gid == 0 && (l.mode&unix.S_IFMT == unix.S_IFDIR || (st.Nlink == 1 && st.Size == 0))
	}
	if !exact() {
		return false
	}
	raw, err := os.ReadFile(base + "/fdinfo/" + n)
	return err == nil && l.matches(string(raw)) && exact() && !upgradeReviewExpired(ctx)
}

func ins01FindLock(ctx context.Context, pid int, stamp upgradeJournalStamp, mode uint32) (ins01HeldLock, error) {
	return ins01FindLockAs(ctx, pid, stamp, mode, false)
}

func ins01FindLockAs(ctx context.Context, pid int, stamp upgradeJournalStamp, mode uint32, agent bool) (ins01HeldLock, error) {
	var zero, out ins01HeldLock
	if upgradeReviewExpired(ctx) || pid <= 1 || stamp.Ino == 0 || (mode != unix.S_IFREG|0600 && mode != unix.S_IFDIR|0700) {
		return zero, ErrRecoveryRequired
	}
	entries, err := os.ReadDir("/proc/" + strconv.Itoa(pid) + "/fd")
	if err != nil || len(entries) > 4096 {
		return zero, ErrRecoveryRequired
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil || fd < 0 || fd >= 65536 || upgradeReviewExpired(ctx) {
			return zero, ErrRecoveryRequired
		}
		candidate := ins01HeldLock{pid, fd, stamp.Dev, stamp.Ino, mode}
		if !candidate.heldAs(ctx, agent) {
			continue
		}
		if out != zero {
			return zero, ErrRecoveryRequired
		}
		out = candidate
	}
	if out == zero || !out.heldAs(ctx, agent) {
		return zero, ErrRecoveryRequired
	}
	return out, nil
}
