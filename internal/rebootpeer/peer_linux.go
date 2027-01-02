package rebootpeer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

type image struct {
	dev, ino uint64
	size     int64
	ctime    unix.Timespec
}
type process struct {
	pid   int
	file  *os.File
	stamp image
}

func (p *process) pidFile() *os.File {
	if p == nil {
		return nil
	}
	return p.file
}

// Inherit consumes f on every outcome. SO_PEERCRED identifies the socket
// creator. Only an unnamed pair created by the current root parent is valid.
// Check address lengths rather than accepting an empty abstract name.
func Inherit(f *os.File) (*Peer, error) {
	if f == nil {
		return nil, errPeer
	}
	defer f.Close()
	fd := int(f.Fd())
	parent := os.Getppid()
	if parent <= 1 || fd < 0 || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return nil, errPeer
	}
	unix.CloseOnExec(fd)
	kind, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if e != nil || kind != unix.SOCK_STREAM {
		return nil, errPeer
	}
	for _, call := range []uintptr{unix.SYS_GETSOCKNAME, unix.SYS_GETPEERNAME} {
		var addr unix.RawSockaddrUnix
		size := uint32(unsafe.Sizeof(addr))
		_, _, errno := syscall.Syscall(call, uintptr(fd), uintptr(unsafe.Pointer(&addr)), uintptr(unsafe.Pointer(&size)))
		if errno != 0 || addr.Family != unix.AF_UNIX || size != uint32(unsafe.Offsetof(addr.Path)) {
			return nil, errPeer
		}
	}
	peer, e := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if e != nil || int(peer.Pid) != parent || peer.Uid != 0 || peer.Gid != 0 ||
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED, 1) != nil {
		return nil, errPeer
	}
	c, e := net.FileConn(f)
	if e != nil {
		return nil, errPeer
	}
	stream, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, errPeer
	}
	pidfd, e := unix.PidfdOpen(parent, 0)
	if e != nil {
		stream.Close()
		return nil, errPeer
	}
	p := &Peer{conn: stream, parent: parent, parentFD: os.NewFile(uintptr(pidfd), "recovery supervisor")}
	if os.Getppid() != parent {
		p.Close()
		return nil, errPeer
	}
	return p, nil
}

func (p *Peer) exchange(ctx context.Context, pin string, server bool) error {
	// The caller starts the client only after the control plane is ready.
	// Both endpoints have SO_PASSCRED enabled before receiving the first byte.
	const hello, ack = 0x71, 0x72
	want := byte(hello)
	send := func(b byte) bool {
		n, err := p.conn.Write([]byte{b})
		return err == nil && n == 1
	}
	if !server {
		want = ack
		if !send(hello) {
			return errPeer
		}
	}
	var buf [1]byte
	oob := make([]byte, unix.CmsgSpace(unix.SizeofUcred))
	n, size, flags, _, err := p.conn.ReadMsgUnix(buf[:], oob)
	if err != nil {
		return errPeer
	}
	messages, err := unix.ParseSocketControlMessage(oob[:size])
	for i := range messages {
		if rights, e := unix.ParseUnixRights(&messages[i]); e == nil {
			for _, fd := range rights {
				unix.Close(fd)
			}
		}
	}
	if err != nil || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n != 1 || buf[0] != want || len(messages) != 1 || len(messages[0].Data) != unix.SizeofUcred {
		return errPeer
	}
	cred, err := unix.ParseUnixCredentials(&messages[0])
	if err != nil || cred.Uid != 0 || cred.Gid != 0 || cred.Pid <= 1 || int(cred.Pid) == os.Getpid() || int(cred.Pid) == p.parent {
		return errPeer
	}
	pid := int(cred.Pid)
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return errPeer
	}
	p.remote = &process{pid: pid, file: os.NewFile(uintptr(fd), "recovery sibling")}
	if !p.remote.verifyImage(ctx, pin) || !p.intact() {
		return errPeer
	}
	if server && !send(ack) {
		return errPeer
	}
	return nil
}

func executable(st unix.Stat_t) (image, bool) {
	return image{uint64(st.Dev), st.Ino, st.Size, st.Ctim}, st.Uid == 0 && st.Gid == 0 && st.Nlink == 1 && st.Ino != 0 &&
		(st.Mode == unix.S_IFREG|0555 || st.Mode == unix.S_IFREG|0755) && st.Size > 0 && st.Size <= 128<<20
}

func (r *process) verifyImage(ctx context.Context, pin string) bool {
	f, err := os.Open("/proc/" + strconv.Itoa(r.pid) + "/exe")
	if err != nil {
		return false
	}
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil {
		return false
	}
	stamp, ok := executable(st)
	if !ok || ctx.Err() != nil {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, stamp.size+1))
	if err != nil || n != stamp.size || hex.EncodeToString(h.Sum(nil)) != pin || ctx.Err() != nil {
		return false
	}
	r.stamp = stamp
	return true
}

func (r *process) matches(parent int) bool {
	dir := "/proc/" + strconv.Itoa(r.pid)
	var st unix.Stat_t
	if unix.Stat(dir+"/exe", &st) != nil {
		return false
	}
	if stamp, ok := executable(st); !ok || stamp != r.stamp {
		return false
	}
	status, err := os.ReadFile(dir + "/status")
	if err != nil || len(status) > 65536 {
		return false
	}
	expected := map[string]string{"PPid:": strconv.Itoa(parent), "Uid:": "0 0 0 0", "Gid:": "0 0 0 0"}
	for line := range strings.SplitSeq(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if want, ok := expected[fields[0]]; ok {
			if strings.Join(fields[1:], " ") != want {
				return false
			}
			delete(expected, fields[0])
		}
	}
	return len(expected) == 0
}

func (p *Peer) intact() bool {
	if os.Getppid() != p.parent || !p.remote.matches(p.parent) {
		return false
	}
	raw, e := p.conn.SyscallConn()
	if e != nil {
		return false
	}
	live := false
	err := raw.Control(func(fd uintptr) {
		fds := []unix.PollFd{
			{Fd: int32(fd), Events: unix.POLLIN | unix.POLLPRI | unix.POLLRDHUP},
			{Fd: int32(p.parentFD.Fd()), Events: unix.POLLIN},
			{Fd: int32(p.remote.file.Fd()), Events: unix.POLLIN},
		}
		for range 8 {
			n, err := unix.Poll(fds, 0)
			if err == unix.EINTR {
				continue
			}
			live = err == nil && n == 0
			break
		}
	})
	return err == nil && live && os.Getppid() == p.parent
}
