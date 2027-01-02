//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
	"unsafe"

	"github.com/shapehost/shapebox/internal/userclient"
	"golang.org/x/sys/unix"
)

// Both reviewed candidates contain this exact operator CLI.
const ins01EligibleCLI = "7d88f9b4ec4e4e45640c7e56bba91fac81d205f49e3ad8ba2048b0fe6905e314"

func ins01VerifiedProgram(path, pin string, mode uint32, self bool) bool {
	if !ins01ExpectedPin(pin) {
		return false
	}
	actual, err := filepath.EvalSymlinks(path)
	if err != nil || actual != path {
		return false
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var before, current, linked unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode != unix.S_IFREG|mode || before.Uid != 0 || before.Gid != 0 ||
		before.Nlink != 1 || before.Size <= 0 || before.Size > 128<<20 {
		return false
	}
	if self && (unix.Stat("/proc/self/exe", &current) != nil || current.Dev != before.Dev || current.Ino != before.Ino) {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, before.Size+1))
	return err == nil && n == before.Size && hex.EncodeToString(h.Sum(nil)) == pin &&
		unix.Lstat(path, &linked) == nil && linked.Dev == before.Dev && linked.Ino == before.Ino &&
		linked.Ctim == before.Ctim && linked.Size == before.Size
}

func ins01IsolatedProfile() bool {
	var tmp unix.Statfs_t
	if unix.Statfs(ins01Private, &tmp) != nil || uint32(tmp.Type) != unix.TMPFS_MAGIC || tmp.Flags&unix.MS_NOEXEC == 0 {
		return false
	}
	var dev uint64
	for _, path := range []string{ins01Private, ins01Private + "/profile", ins01Private + "/review", ins01Archive} {
		var st unix.Stat_t
		root, err := filepath.EvalSymlinks(path)
		if err != nil || root != path || unix.Lstat(path, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 {
			return false
		}
		if path == ins01Private {
			dev = st.Dev
			continue
		}
		if (path == ins01Archive) == (dev == st.Dev) {
			return false
		}
		files, err := os.ReadDir(path)
		if err != nil || len(files) != 0 {
			return false
		}
	}
	var fs unix.Statfs_t
	return unix.Statfs(ins01Archive, &fs) == nil && uint32(fs.Type) == unix.EXT4_SUPER_MAGIC
}

func ins01PeerGuest(side string) bool {
	return ins01PeerProgram(side, "peer-login-v1")
}
func ins01PeerProgram(side, action string) bool {
	if !ins01AllowedAction(action) || action == ins01LaunchAction && (ins01ApprovalDevice(true) == "" || ins01ApprovalDevice(true) == ins01ReviewDevice()) ||
		os.Geteuid() != 0 || os.Getenv("SB_INS01_ACTION") != action ||
		os.Getenv("SB_INS01_PAIR_SHA256") != ins01EligibleReview || os.Getenv("SB_INS01_SHAPEBOX_SHA256") != ins01EligibleCLI {
		return false
	}
	host, err := os.Hostname()
	pid1, perr := os.ReadFile("/proc/1/comm")
	if err != nil || perr != nil || string(pid1) != "systemd\n" {
		return false
	}
	peer, err := net.InterfaceByName("sbpeer0")
	if err != nil || peer.Flags&net.FlagUp == 0 || peer.Flags&net.FlagLoopback != 0 {
		return false
	}
	addresses, err := peer.Addrs()
	if err != nil || len(addresses) != 1 || addresses[0].String() != side+"/30" {
		return false
	}
	path := "/root/ins01vm/ins01vm.test"
	cli := "/root/ins01vm/cp-release/bin/shapebox"
	testMode, cliMode := uint32(0555), uint32(0755)
	switch side {
	case ins01Operator:
		serial, e := os.ReadFile("/sys/class/dmi/id/product_serial")
		vendor, v := os.ReadFile("/sys/class/dmi/id/sys_vendor")
		network, n := net.Interfaces()
		if e != nil || v != nil || n != nil || len(network) != 2 || string(vendor) != "QEMU\n" ||
			!regexp.MustCompile("^operator-[0-9a-f]{24}\n$").Match(serial) || host != "sb-ins01-op" ||
			peer.HardwareAddr.String() != "52:54:00:ab:4a:34" ||
			os.Getenv("SB_INS01_OPERATOR") != "isolated-v1" || !ins01IsolatedProfile() {
			return false
		}
		path, cli = "/root/operator/operator.test", "/root/operator/shapebox"
		testMode, cliMode = 0500, 0500
	case ins01Installed:
		if host != "shapebox-ins01-r1" || os.Getenv("SB_INS01_COORDINATOR") != "isolated-v1" {
			return false
		}
	default:
		return false
	}
	return ins01VerifiedProgram(path, os.Getenv("SB_INS01_TEST_SHA256"), testMode, true) &&
		ins01VerifiedProgram(cli, ins01EligibleCLI, cliMode, false)
}

// Linux renders some abstract addresses and true anonymous pairs with
// the same text. Require the exact kernel address length on both ends.
func ins01Unnamed(fd int) bool {
	for _, op := range []uintptr{unix.SYS_GETSOCKNAME, unix.SYS_GETPEERNAME} {
		var a unix.RawSockaddrUnix
		n := uint32(unsafe.Sizeof(a))
		_, _, e := unix.Syscall(op, uintptr(fd), uintptr(unsafe.Pointer(&a)), uintptr(unsafe.Pointer(&n)))
		if e != 0 || a.Family != unix.AF_UNIX || n != uint32(unsafe.Offsetof(a.Path)) {
			return false
		}
	}
	return true
}

// The fixture supervisor inherits one socket exclusively from the guest
// launcher. Keep the CP observation descriptor separate from this channel.
func ins01ParentSocket(ctx context.Context, fd int) (*net.UnixConn, error) {
	if fd != 3 && fd != 4 {
		return nil, errINS01Peer
	}
	return ins01SupervisorConn(ctx, fd)
}

func ins01SupervisorConn(ctx context.Context, fd int) (*net.UnixConn, error) {
	f := os.NewFile(uintptr(fd), "ins01-control")
	if f == nil {
		return nil, errINS01Peer
	}
	defer f.Close()
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || kind != unix.SOCK_STREAM {
		return nil, errINS01Peer
	}
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || cred.Uid != 0 || cred.Gid != 0 || cred.Pid <= 1 || int(cred.Pid) != os.Getppid() {
		return nil, errINS01Peer
	}
	if !ins01Unnamed(fd) {
		return nil, errINS01Peer
	}
	c, err := net.FileConn(f)
	if err != nil {
		return nil, errINS01Peer
	}
	conn, valid := c.(*net.UnixConn)
	until, ok := ctx.Deadline()
	if !valid || !ok || ctx.Err() != nil || conn.SetDeadline(until) != nil {
		c.Close()
		return nil, errINS01Peer
	}
	return conn, nil
}

// A login-only review carries neither an UpgradeReview nor an installer
// reservation. Both parties must derive the same digest, and the trusted
// host must verify it independently against its original media and CA pins.
func (l *ins01Link) loginReview(test string) string {
	if !ins01ExpectedPin(test) {
		return ""
	}
	installed, operator := ins01Digest(l.local.public.Root), ins01Digest(l.peer.root.Raw)
	if l.local.public.Side == ins01Operator {
		installed, operator = operator, installed
	}
	return ins01Digest([]byte("shapebox/ins01-operator-login-test/v1\x00" + l.local.public.Pair + ins01EligibleCLI + test + installed + operator))
}

func (l *ins01Link) approveLogin(ctx context.Context) error {
	step, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	pin := l.loginReview(os.Getenv("SB_INS01_TEST_SHA256"))
	if _, err := ins01Gate(step, l.local.public.Side, pin, true); err != nil {
		return errINS01Peer
	}
	return nil
}

type ins01Finished struct{ Complete string }
type ins01LoggedOut struct{ Logout string }

func TestINS01Operator(t *testing.T) {
	action := os.Getenv("SB_INS01_ACTION")
	if !ins01PeerProgram(ins01Operator, action) {
		t.Fatal("operator fixture denied")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 17*time.Minute)
	defer cancel()
	l, err := ins01OpenLink(ctx, ins01Operator, ins01EligibleReview)
	if err != nil {
		t.Fatal("operator link refused")
	}
	defer l.close()
	err = l.withDashboard(ctx, func(step context.Context) error {
		actor, err := l.login(step)
		if err != nil {
			return err
		}
		if step.Err() != nil {
			return ins01SessionRefusal(121)
		}
		if ins01ReviewDevice() == "" {
			return ins01SessionRefusal(122)
		}
		if l.approveLogin(step) != nil {
			return ins01SessionRefusal(123)
		}
		if action == ins01LaunchAction {
			if err := l.coordinateOperator(step); err != nil {
				return err
			}
			t.Log("verified authenticated operator coordination")
		}
		var req ins01Finished
		if ins01Receive(l.channel, &req) != nil || req.Complete != actor || step.Err() != nil {
			return ins01SessionRefusal(124)
		}
		client, err := userclient.Open(ins01Profile())
		if err != nil {
			return ins01SessionRefusal(125)
		}
		defer client.Close()
		if client.Logout(step) != nil || ins01Send(l.channel, ins01LoggedOut{actor}) != nil {
			return ins01SessionRefusal(126)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("operator session refused code=%d", ins01SessionCode(err))
	}
	t.Log("verified isolated operator login and logout")
}

func TestINS01VMCoordinator(t *testing.T) {
	ins01RunCoordinator(t, "peer-login-v1")
}
func TestINS01VMLaunch(t *testing.T) {
	ins01RunCoordinator(t, ins01LaunchAction)
}
func ins01RunCoordinator(t *testing.T, action string) {
	t.Helper()
	if !ins01PeerProgram(ins01Installed, action) {
		t.Fatal("coordinator fixture denied")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 17*time.Minute)
	defer cancel()
	var cp, supervisor unix.Stat_t
	if unix.Fstat(3, &cp) != nil || unix.Fstat(4, &supervisor) != nil || cp.Dev == supervisor.Dev && cp.Ino == supervisor.Ino {
		t.Fatal("coordinator requires separate descriptors")
	}
	report, readback, err := ins01ReportSocket(ctx, action, cp, supervisor)
	if err != nil {
		t.Fatal("coordinator report channel unavailable")
	}
	if report != nil {
		defer report.Close()
	}
	if readback != nil {
		defer readback.Close()
	}
	control, err := ins01ParentSocket(ctx, 4)
	if err != nil {
		t.Fatal("coordinator supervisor unavailable")
	}
	defer control.Close()
	observer, err := ins01ParentSocket(ctx, 3)
	if err != nil {
		t.Fatal("control plane observation channel unavailable")
	}
	defer observer.Close()
	l, err := ins01OpenLink(ctx, ins01Installed, ins01EligibleReview)
	if err != nil {
		t.Fatal("coordinator link refused")
	}
	defer l.close()
	l.report, l.readback = report, readback
	err = l.withDashboard(ctx, func(step context.Context) error {
		actor, err := l.bootstrap(step, control)
		if err != nil || l.approveLogin(step) != nil || ins01Send(control, struct{ Login string }{actor}) != nil {
			return errINS01Peer
		}
		if action == ins01LaunchAction {
			if why := l.runInstalled(step, control, observer, actor); why != "" {
				t.Logf("installed launch refused at %s", why)
				return errINS01Peer
			}
			t.Log(ins01LaunchMessage)
		}
		var done ins01Finished
		if ins01Receive(control, &done) != nil || done.Complete != actor || step.Err() != nil || ins01Send(l.channel, done) != nil {
			return errINS01Peer
		}
		var receipt ins01LoggedOut
		if ins01Receive(l.channel, &receipt) != nil || receipt.Logout != actor || ins01Send(control, receipt) != nil {
			return errINS01Peer
		}
		return nil
	})
	if err != nil {
		t.Fatal("coordinator session refused")
	}
	t.Log("verified independent operator session and clean closure")
}
