package serviceinstall

import (
	"context"
	"io"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// The parent compares the complete reply with its own inputs and the PID
// returned by Start. No path, token or administrator session crosses here.
func upgradeLauncherReply(reviewed, boot string, deadline time.Time, pid int) string {
	return "shapebox/upgrade-supervisor-reply/v1\n" + reviewed + "\n" + boot + "\n" + deadline.UTC().Format(time.RFC3339Nano) + "\n" + strconv.Itoa(pid) + "\n"
}

// CheckUpgradeLauncherChild runs only in the freshly executed CLI. It
// consumes the inherited executable and supervisor descriptors. It does
// not open DATA, issue commands or approve the plan named by the digest.
func CheckUpgradeLauncherChild(args []string, out io.Writer) error {
	if len(args) != 3 || out == nil || len(os.Environ()) != 0 {
		return ErrRecoveryRequired
	}
	reviewed, boot := args[0], args[1]
	deadline, err := time.Parse(time.RFC3339Nano, args[2])
	if err != nil || deadline.UTC().Format(time.RFC3339Nano) != args[2] || time.Until(deadline) > 30*time.Second {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	groups, err := os.Getgroups()
	dir, e := os.Getwd()
	if err != nil || len(groups) != 0 || e != nil || dir != "/" || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	var binary, channel unix.Stat_t
	if unix.Fstat(3, &binary) != nil || binary.Mode&unix.S_IFMT != unix.S_IFREG || unix.Fstat(4, &channel) != nil || channel.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return ErrRecoveryRequired
	}
	unix.CloseOnExec(3)
	unix.CloseOnExec(4)
	file := os.NewFile(3, "launcher executable")
	stamp, err := upgradeLauncherStamp(file)
	if file.Close() != nil || err != nil {
		unix.Close(4)
		return ErrRecoveryRequired
	}
	supervisor, err := acceptUpgradeSupervisor(ctx, os.NewFile(4, "launcher child"), reviewed, boot)
	if err != nil {
		return ErrRecoveryRequired
	}
	// Peer credentials and the pidfd identify the launcher. Require it to
	// still be executing the same pinned binary through our acknowledgement.
	parent := "/proc/" + strconv.Itoa(supervisor.parent) + "/exe"
	matches := func() bool {
		var current unix.Stat_t
		return unix.Stat(parent, &current) == nil && interruptedStamp(current) == stamp && supervisor.check(ctx) == nil
	}
	if !matches() {
		supervisor.Close()
		return ErrRecoveryRequired
	}
	reply := upgradeLauncherReply(reviewed, boot, deadline, os.Getpid())
	n, err := io.WriteString(out, reply)
	ok := err == nil && n == len(reply) && matches()
	if supervisor.Close() != nil || !ok || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}
