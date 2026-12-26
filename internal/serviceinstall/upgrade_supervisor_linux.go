//go:build linux

package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

// This channel witnesses the continued presence of the direct launcher.
// It neither inhibits service starts nor supplies authority to mutate a host.
// Only the child endpoint goes through ExtraFiles. The launcher closes its
// copy of that endpoint after Start and retains the other through teardown.
const upgradeCleanupGrace = 30 * time.Second

type upgradeSupervisor struct {
	mu              sync.Mutex
	socket, process *os.File
	parent          int
	image           upgradeJournalStamp
	lifetime        context.Context
	until           time.Time
	stopped, lost   bool
}

func upgradeSupervisorPacket(reviewed, boot string, until time.Time) []byte {
	return []byte("shapebox/upgrade-supervisor/v1\n" + reviewed + "\n" + boot + "\n" + until.UTC().Format(time.RFC3339Nano) + "\n")
}

func supervisorDeadline(ctx context.Context, reviewed, boot string) (time.Time, bool) {
	if upgradeReviewExpired(ctx) || os.Geteuid() != 0 || os.Getuid() != 0 || os.Getegid() != 0 || os.Getgid() != 0 ||
		!validHash(reviewed) || !fsidentity.ValidUUID(boot) {
		return time.Time{}, false
	}
	until, ok := ctx.Deadline()
	current, err := smallText("/proc/sys/kernel/random/boot_id")
	return until, ok && err == nil && current == boot && !upgradeReviewExpired(ctx)
}

// Parent cancellation means loss of service exclusion, distinct from
// canceling the child's forward operation with cleanup still supervised.
type upgradeLauncher struct {
	socket *os.File
	revoke func() error
	done   chan struct{}
	stop   func() bool
}

func (l *upgradeLauncher) Close() error {
	l.stop()
	return l.revoke()
}

func newUpgradeSupervisor(ctx context.Context, reviewed, boot string) (parent *upgradeLauncher, child *os.File, err error) {
	until, ok := supervisorDeadline(ctx, reviewed, boot)
	if !ok || os.Getpid() <= 1 {
		return nil, nil, ErrRecoveryRequired
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	packet := upgradeSupervisorPacket(reviewed, boot, until)
	if unix.SetsockoptInt(pair[1], unix.SOL_SOCKET, unix.SO_PASSCRED, 1) != nil ||
		unix.Send(pair[0], packet, unix.MSG_NOSIGNAL|unix.MSG_DONTWAIT) != nil || upgradeReviewExpired(ctx) {
		unix.Close(pair[0])
		unix.Close(pair[1])
		return nil, nil, ErrRecoveryRequired
	}
	parent = &upgradeLauncher{socket: os.NewFile(uintptr(pair[0]), "upgrade launcher"), done: make(chan struct{})}
	owner := parent
	owner.revoke = sync.OnceValue(func() error {
		defer close(owner.done)
		return owner.socket.Close()
	})
	owner.stop = context.AfterFunc(ctx, func() { owner.revoke() })
	return owner, os.NewFile(uintptr(pair[1]), "upgrade installer"), nil
}

// Consume the inherited file even on failure. Keep a private CLOEXEC copy,
// so the caller cannot later close or reuse our descriptor through child.
func consumeSupervisorSocket(child *os.File) *os.File {
	if child == nil {
		return nil
	}
	raw, err := child.SyscallConn()
	fd := -1
	if err == nil {
		err = raw.Control(func(original uintptr) {
			dup, e := unix.FcntlInt(original, unix.F_DUPFD_CLOEXEC, 3)
			if e == nil {
				fd = dup
			}
		})
	}
	if child.Close() != nil || err != nil || fd < 0 {
		if fd >= 0 {
			unix.Close(fd)
		}
		return nil
	}
	return os.NewFile(uintptr(fd), "upgrade supervisor")
}

func acceptUpgradeSupervisor(ctx context.Context, child *os.File, reviewed, boot string) (*upgradeSupervisor, error) {
	socket := consumeSupervisorSocket(child)
	if socket == nil {
		return nil, ErrRecoveryRequired
	}
	s := &upgradeSupervisor{socket: socket, lifetime: ctx, parent: os.Getppid()}
	accepted := false
	defer func() {
		if !accepted {
			s.Close()
		}
	}()
	deadline, ok := supervisorDeadline(ctx, reviewed, boot)
	if !ok || s.parent <= 1 {
		return nil, ErrRecoveryRequired
	}
	fd := int(socket.Fd())
	for option, want := range map[int]int{unix.SO_DOMAIN: unix.AF_UNIX, unix.SO_TYPE: unix.SOCK_SEQPACKET, unix.SO_PASSCRED: 1} {
		if got, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, option); err != nil || got != want {
			return nil, ErrRecoveryRequired
		}
	}
	peer, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || int(peer.Pid) != s.parent || peer.Uid != 0 || peer.Gid != 0 {
		return nil, ErrRecoveryRequired
	}
	pidfd, err := unix.PidfdOpen(s.parent, 0)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	s.process = os.NewFile(uintptr(pidfd), "upgrade launcher pidfd")
	until, ok := readSupervisorPacket(fd, peer, reviewed, boot)
	// The freezer cleanup has its own thirty-second budget even when
	// the entire forward deadline has already been consumed.
	// Even a longer owner lease cannot extend the child process lifetime.
	s.until = deadline.Add(upgradeCleanupGrace)
	if !ok || s.until.After(until) {
		return nil, ErrRecoveryRequired
	}
	if s.check(ctx) != nil {
		return nil, ErrRecoveryRequired
	}
	accepted = true
	return s, nil
}

// SO_PEERCRED names the socket creator. Require the same sender on the
// single packet, already queued before exec. Never wait for more data.
func readSupervisorPacket(fd int, peer *unix.Ucred, reviewed, boot string) (time.Time, bool) {
	var packet [256]byte
	oob := make([]byte, unix.CmsgSpace(unix.SizeofUcred))
	n, count, flags, _, err := unix.Recvmsg(fd, packet[:], oob, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return time.Time{}, false
	}
	messages, err := unix.ParseSocketControlMessage(oob[:count])
	for i := range messages {
		if rights, e := unix.ParseUnixRights(&messages[i]); e == nil {
			for _, right := range rights {
				unix.Close(right)
			}
		}
	}
	if err != nil || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n == 0 || len(messages) != 1 || len(messages[0].Data) != unix.SizeofUcred {
		return time.Time{}, false
	}
	cred, err := unix.ParseUnixCredentials(&messages[0])
	if err != nil || *cred != *peer {
		return time.Time{}, false
	}
	fields := bytes.Split(packet[:n], []byte{'\n'})
	if len(fields) != 5 {
		return time.Time{}, false
	}
	until, err := time.Parse(time.RFC3339Nano, string(fields[3]))
	return until, err == nil && bytes.Equal(packet[:n], upgradeSupervisorPacket(reviewed, boot, until))
}

func (s *upgradeSupervisor) check(ctx context.Context) error {
	return s.checkChannel(ctx, false)
}

// checkThaw is only for unwinding an owned freezer request. The launcher
// must budget cleanup in its packet deadline. Cancellation of the forward
// context cannot extend that deadline or revive a lost channel.
func (s *upgradeSupervisor) checkThaw(ctx context.Context) error {
	return s.checkChannel(ctx, true)
}

func supervisorPoll(fds []unix.PollFd, poll func([]unix.PollFd, int) (int, error)) (int, error) {
	n, err := poll(fds, 0)
	// Async preemption can interrupt a zero-timeout poll.
	for retry := 0; err == unix.EINTR && retry < 8; retry++ {
		n, err = poll(fds, 0)
	}
	return n, err
}

func (s *upgradeSupervisor) checkChannel(ctx context.Context, thaw bool) error {
	if s == nil {
		return ErrRecoveryRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lost || s.socket == nil || s.process == nil {
		s.lost = true
		return ErrRecoveryRequired
	}
	defer runtime.KeepAlive(s)
	fds := []unix.PollFd{
		{Fd: int32(s.socket.Fd()), Events: unix.POLLIN | unix.POLLPRI | unix.POLLRDHUP},
		{Fd: int32(s.process.Fd()), Events: unix.POLLIN},
	}
	n, err := supervisorPoll(fds, unix.Poll)
	// A pidfd survives exec. Once the launcher image is bound, require
	// both processes to keep it even while unwinding a freezer request.
	if s.image != (upgradeJournalStamp{}) {
		var parent, child unix.Stat_t
		if unix.Stat("/proc/"+strconv.Itoa(s.parent)+"/exe", &parent) != nil ||
			unix.Stat("/proc/self/exe", &child) != nil ||
			interruptedStamp(parent) != s.image || interruptedStamp(child) != s.image {
			s.lost = true
			return ErrRecoveryRequired
		}
	}
	if err != nil || n != 0 || os.Getppid() != s.parent || !time.Now().Before(s.until) {
		s.lost = true
		return ErrRecoveryRequired
	}
	if upgradeReviewExpired(s.lifetime) || upgradeReviewExpired(ctx) {
		s.stopped = true
	}
	if thaw {
		if upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		if deadline, ok := ctx.Deadline(); !ok || deadline.After(s.until) {
			return ErrRecoveryRequired
		}
	} else if s.stopped {
		return ErrRecoveryRequired
	}
	return nil
}

func (s *upgradeSupervisor) Close() error {
	if s == nil {
		return ErrRecoveryRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.socket == nil {
		return ErrRecoveryRequired
	}
	failed := s.socket.Close() != nil || s.lost || s.stopped
	if s.process != nil && s.process.Close() != nil {
		failed = true
	}
	s.socket, s.process, s.lost = nil, nil, true
	if failed {
		return ErrRecoveryRequired
	}
	return nil
}

// Stage packets travel on a separate socket from the supervisor liveness
// channel. Set credential delivery before either peer can queue a packet.
func newStageSocketPair() (*os.File, *os.File, error) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	for _, fd := range pair {
		if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED, 1) != nil {
			unix.Close(pair[0])
			unix.Close(pair[1])
			return nil, nil, ErrRecoveryRequired
		}
	}
	return os.NewFile(uintptr(pair[0]), "stage supervisor"), os.NewFile(uintptr(pair[1]), "stage installer"), nil
}

// The caller exclusively owns the descriptor for the whole operation.
func stageSocketFD(ctx context.Context, socket *os.File) (int, bool) {
	if socket == nil || upgradeReviewExpired(ctx) {
		return -1, false
	}
	if _, ok := ctx.Deadline(); !ok {
		return -1, false
	}
	fd := int(socket.Fd())
	for option, want := range map[int]int{unix.SO_DOMAIN: unix.AF_UNIX, unix.SO_TYPE: unix.SOCK_SEQPACKET, unix.SO_PASSCRED: 1} {
		if got, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, option); err != nil || got != want {
			return -1, false
		}
	}
	return fd, !upgradeReviewExpired(ctx)
}

const stagePacketLimit = 512

func stageSend(ctx context.Context, socket *os.File, packet []byte) error {
	defer runtime.KeepAlive(socket)
	fd, ok := stageSocketFD(ctx, socket)
	if !ok || len(packet) == 0 || len(packet) > stagePacketLimit {
		return ErrRecoveryRequired
	}
	n, err := unix.SendmsgN(fd, packet, nil, nil, unix.MSG_NOSIGNAL|unix.MSG_DONTWAIT)
	if err != nil || n != len(packet) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// SO_PEERCRED would name the socket creator even when the child sent
// this packet. Check the kernel credentials of this send against the PID
// retained by the caller. A final reply can arrive together with POLLHUP.
func stageReceive(ctx context.Context, socket *os.File, pid int) ([]byte, error) {
	defer runtime.KeepAlive(socket)
	fd, ok := stageSocketFD(ctx, socket)
	if !ok || pid <= 1 {
		return nil, ErrRecoveryRequired
	}
	until, _ := ctx.Deadline()
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		left := time.Until(until)
		if left <= 0 || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		wait := int(min(10, (left-1)/time.Millisecond+1))
		n, err := unix.Poll(fds, wait)
		if err == unix.EINTR || err == nil && n == 0 {
			continue
		}
		if err != nil || fds[0].Revents&unix.POLLIN == 0 || fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		break
	}

	packet := make([]byte, stagePacketLimit)
	// Linux discards excess rights when the control buffer fills. Close
	// any delivered rights before inspecting lengths or cancellation.
	oob := make([]byte, unix.CmsgSpace(unix.SizeofUcred))
	n, count, flags, _, err := unix.Recvmsg(fd, packet, oob, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	messages, err := unix.ParseSocketControlMessage(oob[:count])
	for i := range messages {
		if rights, e := unix.ParseUnixRights(&messages[i]); e == nil {
			for _, right := range rights {
				unix.Close(right)
			}
		}
	}
	if err != nil || n == 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || len(messages) != 1 || len(messages[0].Data) != unix.SizeofUcred {
		return nil, ErrRecoveryRequired
	}
	cred, err := unix.ParseUnixCredentials(&messages[0])
	if err != nil || int(cred.Pid) != pid || cred.Uid != 0 || cred.Gid != 0 || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	return packet[:n], nil
}
