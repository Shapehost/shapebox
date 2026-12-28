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
// consumes the executable, supervision socket and stage socket. It does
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
	var binary, channel, stage unix.Stat_t
	if unix.Fstat(3, &binary) != nil || binary.Mode&unix.S_IFMT != unix.S_IFREG || unix.Fstat(4, &channel) != nil || channel.Mode&unix.S_IFMT != unix.S_IFSOCK || unix.Fstat(5, &stage) != nil || stage.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return ErrRecoveryRequired
	}
	image, control, endpoint := os.NewFile(3, "launcher executable"), os.NewFile(4, "launcher child"), os.NewFile(5, "stage child")
	if !separateStageFiles(image, control, endpoint) {
		image.Close()
		control.Close()
		endpoint.Close()
		return ErrRecoveryRequired
	}
	supervisor, err := acceptUpgradeLauncher(ctx, image, control, reviewed, boot)
	if err != nil {
		endpoint.Close()
		return ErrRecoveryRequired
	}
	client, err := newStageClient(ctx, endpoint, supervisor, reviewed, boot)
	if err != nil {
		supervisor.Close()
		return ErrRecoveryRequired
	}
	_, err = client.exchange(ctx, "probe", 0)
	if client.close() != nil || err != nil || supervisor.check(ctx) != nil {
		supervisor.Close()
		return ErrRecoveryRequired
	}
	reply := upgradeLauncherReply(reviewed, boot, deadline, os.Getpid())
	n, err := io.WriteString(out, reply)
	ok := err == nil && n == len(reply) && supervisor.check(ctx) == nil
	if supervisor.Close() != nil || !ok || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// Both rehearsal and installed preflight consume the same two inherited
// descriptors exactly once. Never accept a channel alone for either path.
func acceptUpgradeLauncher(ctx context.Context, binary, channel *os.File, reviewed, boot string) (*upgradeSupervisor, error) {
	stamp, err := upgradeLauncherStamp(binary)
	if binary == nil || binary.Close() != nil || err != nil {
		if channel != nil {
			channel.Close()
		}
		return nil, ErrRecoveryRequired
	}
	s, err := acceptUpgradeSupervisor(ctx, channel, reviewed, boot)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	s.image = stamp
	if s.check(ctx) != nil {
		s.Close()
		return nil, ErrRecoveryRequired
	}
	return s, nil
}
