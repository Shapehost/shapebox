//go:build linux

package hostruntime

import (
	"context"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const fleetStartPath = "/run/shapebox-fleet-start.sock"
const fleetStartTimeout = 15 * time.Second

// Hold the named socket inode open. Reopening by name must keep finding
// this exact object in the same root-owned /run as the fleet lock.
type fleetStartStamp struct {
	mount, inode uint64
	changed      unix.StatxTimestamp
}

func fleetStartSocket() (int, fleetStartStamp, error) {
	var zero fleetStartStamp
	dir, err := unix.Openat2(unix.AT_FDCWD, "/run", &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return -1, zero, ErrRecoveryRequired
	}
	defer unix.Close(dir)
	var root, st unix.Statx_t
	const mask = unix.STATX_MNT_ID | unix.STATX_UID | unix.STATX_GID | unix.STATX_MODE | unix.STATX_TYPE | unix.STATX_INO | unix.STATX_CTIME | unix.STATX_NLINK
	if unix.Statx(dir, "", unix.AT_EMPTY_PATH, mask, &root) != nil || root.Mask&mask != mask || root.Uid != 0 || root.Mode&0022 != 0 || root.Mnt_id == 0 {
		return -1, zero, ErrRecoveryRequired
	}
	fd, err := unix.Openat2(dir, filepath.Base(fleetStartPath), &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS,
	})
	if err == unix.ENOENT {
		return -1, zero, nil
	}
	if err != nil {
		return -1, zero, ErrRecoveryRequired
	}
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, mask, &st) != nil || st.Mask&mask != mask || st.Mnt_id != root.Mnt_id || st.Mode != unix.S_IFSOCK|0600 || st.Uid != 0 || (st.Gid != 0 && st.Gid != 61002) || st.Nlink != 1 || st.Ino == 0 {
		unix.Close(fd)
		return -1, zero, ErrRecoveryRequired
	}
	return fd, fleetStartStamp{st.Mnt_id, st.Ino, st.Ctime}, nil
}

func (s fleetStartStamp) current() bool {
	fd, got, err := fleetStartSocket()
	if fd >= 0 {
		defer unix.Close(fd)
	}
	return err == nil && got == s
}

// FleetStartGate is single-use. The installer serializes Admit and Close
// and lends its lease to the admission callbacks for their entire duration.
type FleetStartGate struct {
	self            *FleetStartGate
	listener        *net.UnixListener
	pin             int
	stamp           fleetStartStamp
	tried, admitted bool
}

// BeginStartGate binds without replacing any existing fence. On failure
// after bind, leave the socket for explicit recovery.
func (h *FleetHandoff) BeginStartGate() (*FleetStartGate, error) {
	if !h.Intact() || !h.held || os.Geteuid() != 0 || !(fleetStartStamp{}).current() {
		return nil, ErrRecoveryRequired
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	file := os.NewFile(uintptr(fd), fleetStartPath)
	defer file.Close()
	// Linux derives the filesystem socket permissions from the socket
	// inode and the umask at bind time. Never chmod a pathname after bind.
	if unix.Fchmod(fd, 0600) != nil || unix.Bind(fd, &unix.SockaddrUnix{Name: fleetStartPath}) != nil || unix.Listen(fd, 1) != nil {
		return nil, ErrRecoveryRequired
	}
	ln, err := net.FileListener(file)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	listener, ok := ln.(*net.UnixListener)
	if !ok {
		ln.Close()
		return nil, ErrRecoveryRequired
	}
	listener.SetUnlinkOnClose(false)
	pin, stamp, err := fleetStartSocket()
	if err != nil || pin < 0 || stamp.mount != h.stamp.mount || !h.Intact() {
		listener.Close()
		if pin >= 0 {
			unix.Close(pin)
		}
		return nil, ErrRecoveryRequired
	}
	g := &FleetStartGate{listener: listener, pin: pin, stamp: stamp}
	g.self = g
	return g, nil
}

func fleetStartPeer(c *net.UnixConn, helper bool) int {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	var pid int
	if raw.Control(func(fd uintptr) {
		peer, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if e == nil && peer.Pid > 1 && peer.Uid == 0 && (peer.Gid == 61002 || !helper && peer.Gid == 0) {
			pid = int(peer.Pid)
		}
	}) != nil {
		return 0
	}
	return pid
}

func fleetStartWrite(c *net.UnixConn, p []byte) bool {
	n, err := c.Write(p)
	return err == nil && n == len(p)
}
func fleetStartRead(c *net.UnixConn, p []byte) bool {
	n, _, flags, _, err := c.ReadMsgUnix(p, nil)
	return err == nil && n == len(p) && flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) == 0
}

// Admit verifies the connecting helper before the installer releases the
// lease. Only a second independent check of the new holder can authorize
// setup. The helper echoes a fresh challenge after acquiring the lock.
func (g *FleetStartGate) Admit(ctx context.Context, before, after func(context.Context, int) error) error {
	if g == nil || g.self != g || g.listener == nil || g.tried {
		return ErrRecoveryRequired
	}
	g.tried = true
	if ctx == nil || before == nil || after == nil || ctx.Err() != nil || !g.stamp.current() {
		return ErrRecoveryRequired
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return ErrRecoveryRequired
	}
	listener := g.listener
	if listener.SetDeadline(deadline) != nil {
		return ErrRecoveryRequired
	}
	stop := context.AfterFunc(ctx, func() { listener.SetDeadline(time.Now()) })
	c, err := listener.AcceptUnix()
	stop()
	if err != nil {
		return ErrRecoveryRequired
	}
	defer c.Close()
	if c.SetDeadline(deadline) != nil {
		return ErrRecoveryRequired
	}
	interrupt := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer interrupt()
	pid := fleetStartPeer(c, true)
	live := func() bool { return g.stamp.current() && ctx.Err() == nil && time.Now().Before(deadline) }
	var challenge, reply [32]byte
	rand.Read(challenge[:])
	if pid == 0 || !live() || before(ctx, pid) != nil || !live() || !fleetStartWrite(c, challenge[:]) ||
		!fleetStartRead(c, reply[:]) || reply != challenge || !live() || after(ctx, pid) != nil || !live() ||
		!fleetStartWrite(c, []byte{1}) || !fleetStartRead(c, reply[:1]) || reply[0] != 2 || !live() {
		return ErrRecoveryRequired
	}
	g.admitted = true
	return nil
}

// Abort keeps the fence if the service job failed after admission.
func (g *FleetStartGate) Abort() {
	if g != nil && g.self == g {
		g.admitted = false
		_ = g.Close()
	}
}

// Close never clears an uncertain admission or a replacement socket.
func (g *FleetStartGate) Close() error {
	if g == nil || g.self != g || g.listener == nil {
		return ErrRecoveryRequired
	}
	err := g.listener.Close()
	g.listener = nil
	defer unix.Close(g.pin)
	if err != nil || !g.admitted || !g.stamp.current() || unix.Unlink(fleetStartPath) != nil {
		return ErrRecoveryRequired
	}
	return nil
}

// Ordinary starts require absence on both sides of flock. A fence is
// published only under an exclusive installer claim, so a client that
// raced its creation cannot enter delegated setup without admission.
func takeFleetStartLock(f *os.File, limits FleetLimits) error {
	pin, stamp, err := fleetStartSocket()
	if err != nil {
		return ErrRecoveryRequired
	}
	if pin < 0 {
		if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
			return ErrBusy
		}
		if !stamp.current() {
			return ErrRecoveryRequired
		}
		return nil
	}
	defer unix.Close(pin)
	if os.Geteuid() != 0 || os.Getegid() != 61002 {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(context.Background(), fleetStartTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unixpacket", fleetStartPath)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer conn.Close()
	c, ok := conn.(*net.UnixConn)
	if !ok || c.SetDeadline(deadline) != nil || fleetStartPeer(c, false) == 0 {
		return ErrRecoveryRequired
	}
	var challenge [32]byte
	var grant [1]byte
	if !fleetStartRead(c, challenge[:]) || !stamp.current() || ctx.Err() != nil {
		return ErrRecoveryRequired
	}
	if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return ErrBusy
	}
	if !fleetIdentityIntact(f, limits) || !stamp.current() || !fleetStartWrite(c, challenge[:]) ||
		!fleetStartRead(c, grant[:]) || grant[0] != 1 || !fleetIdentityIntact(f, limits) || !stamp.current() || ctx.Err() != nil ||
		!fleetStartWrite(c, []byte{2}) {
		return ErrRecoveryRequired
	}
	return nil
}
