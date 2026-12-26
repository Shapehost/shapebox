//go:build linux

package serviceinstall

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// CheckUpgradeLauncher rehearses only the launcher and child exchange.
// It grants no service authority and never selects an installed release.
func CheckUpgradeLauncher(ctx context.Context, reviewed string) error {
	if upgradeReviewExpired(ctx) || !validHash(reviewed) {
		return ErrRecoveryRequired
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ErrRecoveryRequired
	}
	binary, err := os.Open("/proc/self/exe")
	if err != nil {
		return ErrRecoveryRequired
	}
	err = checkUpgradeLauncher(ctx, binary, reviewed, boot)
	if binary.Close() != nil || err != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// Both processes compare the inherited executable with their running image.
// A matching filename, or even a byte-identical copy, cannot substitute.
func upgradeLauncherStamp(binary *os.File) (upgradeJournalStamp, error) {
	var zero upgradeJournalStamp
	var proc unix.Statfs_t
	var held, running unix.Stat_t
	if binary == nil {
		return zero, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(binary)
	if unix.Statfs("/proc/self", &proc) != nil || proc.Type != unix.PROC_SUPER_MAGIC ||
		unix.Fstat(int(binary.Fd()), &held) != nil || unix.Stat("/proc/self/exe", &running) != nil ||
		interruptedStamp(held) != interruptedStamp(running) {
		return zero, ErrRecoveryRequired
	}
	for _, st := range []unix.Stat_t{held, running} {
		if st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Ino == 0 || st.Size <= 0 || st.Size > 512<<20 ||
			(st.Mode != unix.S_IFREG|0555 && st.Mode != unix.S_IFREG|0755) {
			return zero, ErrRecoveryRequired
		}
	}
	return interruptedStamp(held), nil
}

func checkUpgradeLauncher(ctx context.Context, binary *os.File, reviewed, boot string) (result error) {
	until, ok := supervisorDeadline(ctx, reviewed, boot)
	if !ok {
		return ErrRecoveryRequired
	}
	deadline := until.Add(-upgradeCleanupGrace)
	if limit := time.Now().Add(30 * time.Second); deadline.After(limit) {
		deadline = limit
	}
	forward, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	before, err := upgradeLauncherStamp(binary)
	if err != nil || upgradeReviewExpired(forward) {
		return ErrRecoveryRequired
	}
	// Forward expiry disallows success, but the supervisor retains its
	// independent cleanup interval. Only its revocation kills the child.
	lifetime, revoke := upgradeChildLifetime(ctx, deadline)
	defer revoke()
	parent, child, err := newUpgradeSupervisor(lifetime, reviewed, boot)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if parent.Close() != nil || upgradeReviewExpired(forward) {
			result = ErrRecoveryRequired
		}
	}()
	intact := func() bool {
		select {
		case <-parent.done:
			return false
		default:
		}
		stamp, err := upgradeLauncherStamp(binary)
		current, live := supervisorDeadline(ctx, reviewed, boot)
		return err == nil && stamp == before && live && current.Equal(until)
	}

	socket, stage, err := newStageSocketPair()
	if err != nil {
		child.Close()
		return ErrRecoveryRequired
	}
	defer socket.Close()
	defer stage.Close()
	cmd := exec.CommandContext(lifetime, "/proc/self/fd/3", UpgradeSupervisorChildCommand,
		reviewed, boot, deadline.UTC().Format(time.RFC3339Nano))
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{binary, child, stage}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{}}}
	cmd.WaitDelay = time.Second
	var out, diagnostics boundedOutput
	cmd.Stdout, cmd.Stderr = &out, &diagnostics
	if !intact() || upgradeReviewExpired(forward) || cmd.Start() != nil {
		child.Close()
		return ErrRecoveryRequired
	}
	// The launcher must not keep the installer endpoint alive. Always reap
	// the child, including when a post-start identity check fails.
	controlErr, stageErr := child.Close(), stage.Close()
	verified := controlErr == nil && stageErr == nil && intact() && serveStageProbe(forward, socket, cmd.Process.Pid, before, reviewed, boot) == nil
	if !verified {
		revoke()
	}
	err = cmd.Wait()
	if !verified || err != nil || !intact() || diagnostics.buf.Len() != 0 ||
		out.buf.String() != upgradeLauncherReply(reviewed, boot, deadline, cmd.Process.Pid) {
		return ErrRecoveryRequired
	}
	return nil
}

func upgradeChildLifetime(owner context.Context, forward time.Time) (context.Context, context.CancelFunc) {
	return context.WithDeadline(owner, forward.Add(upgradeCleanupGrace))
}
