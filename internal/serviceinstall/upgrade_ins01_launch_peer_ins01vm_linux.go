//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ins01LeaseSocketDir   = "/root/ins01vm/launch-relay"
	ins01LeaseSocket      = ins01LeaseSocketDir + "/child.socket"
	ins01LeaseImage       = "/root/ins01vm/ins01vm.test"
	ins01LeaseControlArgs = ins01LeaseImage + "\x00-test.run=^TestINS01VMLaunch$\x00-test.v\x00-test.count=1\x00-test.timeout=18m\x00"
	ins01LeaseChildArgs   = "/proc/self/fd/3\x00" + installedUpgradeChildCommand + "\x00"
)

type ins01RelayPin struct {
	root                     *os.File
	directory, socket, image upgradeJournalStamp
}

// A dedicated empty directory is created once by the supervisor. Retain the
// socket entry through retirement. Never unlink or reuse an earlier address.
func pinINS01Relay(root *os.File) (ins01RelayPin, error) {
	var zero ins01RelayPin
	dir, ok := ownerDirectoryStamp(root)
	if !ok || root.Name() != ins01LeaseSocketDir {
		return zero, ErrRecoveryRequired
	}
	var st unix.Stat_t
	if unix.Lstat(ins01LeaseSocket, &st) != nil || st.Mode != unix.S_IFSOCK|0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Ino == 0 {
		return zero, ErrRecoveryRequired
	}
	image, err := os.Open(ins01LeaseImage)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	pin, err := upgradeLauncherStamp(image)
	if image.Close() != nil || err != nil {
		return zero, ErrRecoveryRequired
	}
	out := ins01RelayPin{root, dir, interruptedStamp(st), pin}
	if !out.intact() {
		return zero, ErrRecoveryRequired
	}
	return out, nil
}

func (p ins01RelayPin) intact() bool {
	dir, ok := ownerDirectoryStamp(p.root)
	var st, img, self unix.Stat_t
	return ok && p.root.Name() == ins01LeaseSocketDir && dir == p.directory &&
		unix.Lstat(ins01LeaseSocket, &st) == nil && interruptedStamp(st) == p.socket &&
		unix.Lstat(ins01LeaseImage, &img) == nil && interruptedStamp(img) == p.image &&
		unix.Stat("/proc/self/exe", &self) == nil && interruptedStamp(self) == p.image
}

func ins01RelaySocket() (*os.File, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED, 1) != nil {
		unix.Close(fd)
		return nil, ErrRecoveryRequired
	}
	return os.NewFile(uintptr(fd), "INS01 child relay"), nil
}

func listenINS01Relay(ctx context.Context, root *os.File) (ins01RelayPin, *os.File, error) {
	var zero ins01RelayPin
	_, ok := ownerDirectoryStamp(root)
	if !ok || root.Name() != ins01LeaseSocketDir || upgradeReviewExpired(ctx) {
		return zero, nil, ErrRecoveryRequired
	}
	entries, err := os.ReadDir(ins01LeaseSocketDir)
	if err != nil || len(entries) != 0 {
		return zero, nil, ErrRecoveryRequired
	}
	socket, err := ins01RelaySocket()
	if err != nil {
		return zero, nil, ErrRecoveryRequired
	}
	fd := int(socket.Fd())
	if unix.Bind(fd, &unix.SockaddrUnix{Name: ins01LeaseSocket}) != nil ||
		unix.Chmod(ins01LeaseSocket, 0600) != nil || unix.Listen(fd, 1) != nil || root.Sync() != nil {
		socket.Close()
		return zero, nil, ErrRecoveryRequired
	}
	p, err := pinINS01Relay(root)
	if err != nil || upgradeReviewExpired(ctx) {
		socket.Close()
		return zero, nil, ErrRecoveryRequired
	}
	return p, socket, nil
}

func (p ins01RelayPin) accept(ctx context.Context, socket *os.File) (*os.File, error) {
	fd, ok := stageSocketFD(ctx, socket)
	if !ok || !p.intact() || !ins01RelayNamed(fd, false) || unix.SetNonblock(fd, true) != nil {
		return nil, ErrRecoveryRequired
	}
	until, _ := ctx.Deadline()
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for !upgradeReviewExpired(ctx) {
		wait := int(min(10, time.Until(until)/time.Millisecond+1))
		if wait <= 0 {
			break
		}
		n, err := unix.Poll(fds, wait)
		if err == unix.EINTR || err == nil && n == 0 {
			continue
		}
		if err != nil || n != 1 || fds[0].Revents != unix.POLLIN || !p.intact() {
			break
		}
		next, _, err := unix.Accept4(fd, unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK)
		if err != nil {
			break
		}
		if unix.SetsockoptInt(next, unix.SOL_SOCKET, unix.SO_PASSCRED, 1) != nil || upgradeReviewExpired(ctx) {
			unix.Close(next)
			break
		}
		return os.NewFile(uintptr(next), "INS01 accepted child"), nil
	}
	return nil, ErrRecoveryRequired
}

func (p ins01RelayPin) connect(ctx context.Context) (*os.File, error) {
	if !p.intact() || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	socket, err := ins01RelaySocket()
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	if unix.Connect(int(socket.Fd()), &unix.SockaddrUnix{Name: ins01LeaseSocket}) != nil || !p.intact() || upgradeReviewExpired(ctx) {
		socket.Close()
		return nil, ErrRecoveryRequired
	}
	return socket, nil
}

// The launcher is the only permitted parent. Match the complete child
// argv, real parent, credentials and executable on both sides. A pidfd
// catches PID reuse while the executable stamp checks for exec.
func (p ins01RelayPin) processes(parent, child int) bool {
	if !p.intact() || parent <= 1 || child <= 1 || parent == child {
		return false
	}
	for _, role := range []struct {
		pid  int
		args string
	}{{parent, ins01LeaseControlArgs}, {child, ins01LeaseChildArgs}} {
		proc := "/proc/" + strconv.Itoa(role.pid)
		var st unix.Stat_t
		if unix.Stat(proc+"/exe", &st) != nil || interruptedStamp(st) != p.image {
			return false
		}
		cmd, err := os.ReadFile(proc + "/cmdline")
		if err != nil || !bytes.Equal(cmd, []byte(role.args)) {
			return false
		}
	}
	proc := "/proc/" + strconv.Itoa(child)
	status, err := os.ReadFile(proc + "/status")
	if err != nil {
		return false
	}
	return ins01RelayStatus(string(status), parent)
}

func ins01RelayStatus(status string, parent int) bool {
	need := map[string]string{"PPid:": strconv.Itoa(parent), "Uid:": "0 0 0 0", "Gid:": "0 0 0 0", "Groups:": ""}
	for line := range strings.SplitSeq(status, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if want, ok := need[fields[0]]; ok {
			if strings.Join(fields[1:], " ") != want {
				return false
			}
			delete(need, fields[0])
		}
	}
	return len(need) == 0
}

func (p ins01RelayPin) authorize(ctx context.Context, socket *os.File, installer bool) (ins01Relay, *os.File, error) {
	var zero ins01Relay
	fd, ok := stageSocketFD(ctx, socket)
	if !ok || !p.intact() {
		return zero, nil, ErrRecoveryRequired
	}
	if !ins01RelayNamed(fd, installer) {
		return zero, nil, ErrRecoveryRequired
	}
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || cred == nil || cred.Uid != 0 || cred.Gid != 0 || cred.Pid <= 1 {
		return zero, nil, ErrRecoveryRequired
	}
	pid := int(cred.Pid)
	parent, child := os.Getpid(), pid
	if installer {
		parent, child = pid, os.Getpid()
	}
	fdPID, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return zero, nil, ErrRecoveryRequired
	}
	guard := os.NewFile(uintptr(fdPID), "INS01 relay peer")
	live := func(step context.Context) bool {
		if upgradeReviewExpired(ctx) || upgradeReviewExpired(step) || !p.processes(parent, child) {
			return false
		}
		peerFD := int(guard.Fd())
		if peerFD < 0 {
			return false
		}
		n, err := supervisorPoll([]unix.PollFd{{Fd: int32(peerFD), Events: unix.POLLIN}}, unix.Poll)
		return err == nil && n == 0 && !upgradeReviewExpired(ctx) && !upgradeReviewExpired(step)
	}
	r := ins01Relay{socket, pid, live}
	if !r.intact(ctx) {
		guard.Close()
		return zero, nil, ErrRecoveryRequired
	}
	return r, guard, nil
}

func ins01RelayNamed(fd int, installer bool) bool {
	name := unix.Getsockname
	if installer {
		name = unix.Getpeername
	}
	addr, err := name(fd)
	u, ok := addr.(*unix.SockaddrUnix)
	return err == nil && ok && u.Name == ins01LeaseSocket
}
