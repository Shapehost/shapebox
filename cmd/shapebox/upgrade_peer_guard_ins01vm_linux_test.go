//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

const (
	ins01LaunchFence = "/root/ins01vm/launch-exclusive.lock"
	ins01ParentFile  = "/run/sb-media/install.py"
)

// The guest is isolated by its host. The only administrator in the
// installed guest is the immutable media program holding this anonymous
// channel. A separate lock excludes cooperating service operations.
// It cannot fence an untrusted administrator or a second hypervisor.
type ins01GuestGuard struct {
	pid           int
	channel       *net.UnixConn
	parent, lock  *os.File
	fence, script unix.Stat_t
	stop          context.CancelFunc
	lost, done    chan struct{}
	once          sync.Once
}

func (g *ins01GuestGuard) lose() error {
	if g != nil && g.lost != nil {
		g.once.Do(func() { close(g.lost) })
	}
	return errINS01Peer
}

func (g *ins01GuestGuard) proof(ctx context.Context) error {
	if g == nil || g.parent == nil || g.channel == nil || g.lock == nil || g.lost == nil || ctx == nil || ctx.Err() != nil || g.pid <= 1 || os.Getppid() != g.pid {
		return g.lose()
	}
	select {
	case <-g.lost:
		return errINS01Peer
	default:
	}
	if !g.parentIdentity() {
		return g.lose()
	}
	var f unix.Stat_t
	if unix.Lstat(ins01LaunchFence, &f) != nil || f.Dev != g.fence.Dev || f.Ino != g.fence.Ino || f.Ctim != g.fence.Ctim ||
		!fsidentity.ExclusiveFlockHeld(int(g.lock.Fd()), g.fence.Ino) {
		return g.lose()
	}
	raw, err := g.channel.SyscallConn()
	if err != nil {
		return g.lose()
	}
	ready := false
	err = raw.Control(func(fd uintptr) {
		p := []unix.PollFd{{Fd: int32(g.parent.Fd()), Events: unix.POLLIN}, {Fd: int32(fd), Events: unix.POLLIN | unix.POLLRDHUP}}
		cred, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		n, pe := unix.Poll(p, 0)
		ready = e == nil && int(cred.Pid) == g.pid && cred.Uid == 0 && cred.Gid == 0 && pe == nil && n == 0 && p[0].Revents == 0 && p[1].Revents == 0
	})
	if err != nil || !ready || ctx.Err() != nil || os.Getppid() != g.pid {
		return g.lose()
	}
	select {
	case <-g.lost:
		return errINS01Peer
	default:
		return nil
	}
}
func (g *ins01GuestGuard) parentIdentity() bool {
	path := "/proc/" + strconv.Itoa(g.pid)
	cmd, err := os.ReadFile(path + "/cmdline")
	if err != nil || string(cmd) != "python3\x00-ISB\x00"+ins01ParentFile+"\x00" {
		return false
	}
	var py, exe, sc unix.Stat_t
	return unix.Stat("/usr/bin/python3", &py) == nil && unix.Stat(path+"/exe", &exe) == nil && py.Dev == exe.Dev && py.Ino == exe.Ino &&
		unix.Lstat(ins01ParentFile, &sc) == nil && sc.Dev == g.script.Dev && sc.Ino == g.script.Ino && sc.Ctim == g.script.Ctim
}
func ins01GuestMedia() (unix.Stat_t, error) {
	var st unix.Stat_t
	var fs unix.Statfs_t
	serial, err := os.ReadFile("/sys/class/dmi/id/product_serial")
	raw, e := os.ReadFile(ins01ParentFile)
	pin := os.Getenv("SB_INS01_PROGRAM_SHA256")
	if err != nil || !regexp.MustCompile("^install-[0-9a-f]{24}\n$").Match(serial) || e != nil || len(raw) == 0 || len(raw) > 1<<20 || !ins01ExpectedPin(pin) || ins01Digest(raw) != pin ||
		unix.Statfs(ins01ParentFile, &fs) != nil || fs.Flags&unix.MS_RDONLY == 0 || uint32(fs.Type) != unix.ISOFS_SUPER_MAGIC ||
		unix.Lstat(ins01ParentFile, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size != int64(len(raw)) || st.Uid != 0 || st.Gid != 0 ||
		!bytes.Equal(serial, []byte(os.Getenv("SB_INS01_GUEST_SERIAL")+"\n")) {
		return unix.Stat_t{}, errINS01Peer
	}
	return st, nil
}

func ins01ProtectGuest(ctx context.Context, control *net.UnixConn) (*ins01GuestGuard, error) {
	if ctx == nil || ctx.Err() != nil || control == nil || os.Geteuid() != 0 || os.Getenv("SB_INS01_ACTION") != "peer-coordinate-v1" {
		return nil, errINS01Peer
	}
	script, err := ins01GuestMedia()
	if err != nil {
		return nil, errINS01Peer
	}
	g := &ins01GuestGuard{pid: os.Getppid(), channel: control, script: script, lost: make(chan struct{}), done: make(chan struct{})}
	fd, err := unix.PidfdOpen(g.pid, 0)
	if err != nil {
		return nil, errINS01Peer
	}
	g.parent = os.NewFile(uintptr(fd), "media-parent")
	g.lock, err = os.OpenFile(ins01LaunchFence, os.O_CREATE|os.O_EXCL|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		g.parent.Close()
		return nil, errINS01Peer
	}
	fd = int(g.lock.Fd())
	if unix.Fstat(fd, &g.fence) != nil || g.fence.Mode != unix.S_IFREG|0600 || g.fence.Uid != 0 || g.fence.Gid != 0 || g.fence.Nlink != 1 || g.fence.Size != 0 ||
		unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil || g.proof(ctx) != nil {
		g.parent.Close()
		g.lock.Close()
		return nil, errINS01Peer
	}
	watch, stop := context.WithCancel(ctx)
	g.stop = stop
	go func() {
		defer close(g.done)
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-watch.Done():
				if ctx.Err() != nil {
					g.lose()
				}
				return
			case <-ticker.C:
				if g.proof(ctx) != nil {
					return
				}
			}
		}
	}()
	return g, nil
}
func (g *ins01GuestGuard) close(ctx context.Context) error {
	g.stop()
	<-g.done
	ok := g.proof(ctx) == nil
	g.lose()
	a, b := g.parent.Close(), g.lock.Close()
	if !ok || a != nil || b != nil {
		return errINS01Peer
	}
	return nil
}
