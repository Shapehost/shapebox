package serviceinstall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A private single-use stand-in for the gate, never the installed fleet socket.
// SOCK_SEQPACKET preserves message boundaries. A random abstract address dies
// with its listener and cannot unlink a replacement on a failure path.
type notifyProbeGate struct {
	listener                         *net.UnixListener
	invocation                       string
	pid                              int
	tried, admitted, closed, aborted bool
}

func notifyProbePID(c *net.UnixConn, gid uint32) int {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	var pid int
	if raw.Control(func(fd uintptr) {
		u, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err == nil && u.Uid == 0 && u.Gid == gid && u.Pid > 1 {
			pid = int(u.Pid)
		}
	}) != nil {
		return 0
	}
	return pid
}

func notifyProbeRead(c *net.UnixConn, p []byte) bool {
	n, _, flags, _, err := c.ReadMsgUnix(p, nil)
	return err == nil && n == len(p) && flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) == 0
}

func notifyProbeWrite(c net.Conn, p []byte) bool {
	n, err := c.Write(p)
	return err == nil && n == len(p)
}

func (g *notifyProbeGate) Admit(ctx context.Context, before, after func(context.Context, int) error) error {
	until, ok := ctx.Deadline()
	if !ok || g.tried || ctx.Err() != nil || g.listener.SetDeadline(until) != nil {
		return ErrRecoveryRequired
	}
	g.tried = true
	interrupt := context.AfterFunc(ctx, func() { g.listener.SetDeadline(time.Now()) })
	c, err := g.listener.AcceptUnix()
	interrupt()
	if err != nil {
		return ErrRecoveryRequired
	}
	defer c.Close()
	if c.SetDeadline(until) != nil {
		return ErrRecoveryRequired
	}
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer stop()
	pid := notifyProbePID(c, 61002)
	var id, challenge, reply [32]byte
	if pid == 0 || !notifyProbeRead(c, id[:]) || !upgradeID.Match(id[:]) || string(id[:]) == strings.Repeat("0", 32) {
		return ErrRecoveryRequired
	}
	g.pid, g.invocation = pid, string(id[:])
	rand.Read(challenge[:])
	if ctx.Err() != nil || before(ctx, pid) != nil || ctx.Err() != nil ||
		!notifyProbeWrite(c, challenge[:]) || !notifyProbeRead(c, reply[:]) || reply != challenge ||
		ctx.Err() != nil || after(ctx, pid) != nil || ctx.Err() != nil ||
		!notifyProbeWrite(c, []byte{1}) || !notifyProbeRead(c, reply[:1]) || reply[0] != 2 || ctx.Err() != nil {
		return ErrRecoveryRequired
	}
	g.admitted = true
	return nil
}

func (g *notifyProbeGate) Abort() {
	g.aborted = true
	_ = g.listener.Close()
}

func (g *notifyProbeGate) Close() error {
	if g.closed || !g.admitted || g.aborted || g.listener.Close() != nil {
		return ErrRecoveryRequired
	}
	g.closed = true
	return nil
}

// The separate, empty test lease uses nonblocking POSIX record locks so
// F_GETLK reports the owning PID in both directions. Never open it twice in
// one process: closing another descriptor would release that process's lock.
func notifyProbeHeld(f *os.File, pid int) bool {
	l := unix.Flock_t{Type: unix.F_WRLCK}
	return pid > 1 && unix.FcntlFlock(f.Fd(), unix.F_GETLK, &l) == nil &&
		l.Type == unix.F_WRLCK && int(l.Pid) == pid && l.Start == 0 && l.Len == 0
}

func notifyProbeLock(f *os.File, kind int16) error {
	return unix.FcntlFlock(f.Fd(), unix.F_SETLK, &unix.Flock_t{Type: kind})
}

// Only PID 1 starts this role, under the private unit created by the guarded
// guest test. It cannot install a service or initiate a start.
func TestActivationNotifyPeer(t *testing.T) {
	a := flag.Args()
	if len(a) == 0 || a[0] != "notifyprobe-v1" {
		t.Skip("disposable guest peer only")
	}
	if len(a) != 6 || !upgradeID.MatchString(a[4]) || os.Getppid() != 1 ||
		os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 61002 || os.Getegid() != 61002 {
		t.Fatal("unexpected notify peer launch")
	}
	parent, err := strconv.Atoi(a[5])
	var self, caller unix.Stat_t
	var fs unix.Statfs_t
	if err != nil || parent <= 1 || unix.Stat("/proc/self/exe", &self) != nil ||
		unix.Stat("/proc/"+a[5]+"/exe", &caller) != nil || interruptedStamp(self) != interruptedStamp(caller) ||
		unix.Statfs("/proc/self/exe", &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 {
		t.Fatal("unexpected notify fixture executable")
	}
	base := "notifyprobe" + a[4]
	uuid, e1 := os.ReadFile("/sys/class/dmi/id/product_uuid")
	boot, e2 := os.ReadFile("/proc/sys/kernel/random/boot_id")
	serial, e3 := os.ReadFile("/sys/class/dmi/id/product_serial")
	group, e4 := boundedMemoryRead("/proc/self/cgroup")
	id := os.Getenv("INVOCATION_ID")
	const endpoint = "/run/systemd/notify"
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil ||
		!activationVMIdentity(a[1], a[2], a[3], string(uuid), string(boot), string(serial)) ||
		string(group) != "0::/system.slice/"+base+".service\n" || !upgradeID.MatchString(id) || os.Getenv("NOTIFY_SOCKET") != endpoint {
		t.Fatal("cannot bind notify peer to disposable invocation")
	}
	socket, err := net.DialTimeout("unixpacket", "@"+base, 2*time.Second)
	if err != nil {
		t.Fatal("private gate unavailable")
	}
	defer socket.Close()
	c, ok := socket.(*net.UnixConn)
	if !ok || notifyProbePID(c, 0) != parent || c.SetDeadline(time.Now().Add(15*time.Second)) != nil {
		t.Fatal("unexpected gate owner")
	}
	lease, err := os.OpenFile("/run/"+base+".lease", os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal("private test lease unavailable")
	}
	defer lease.Close()
	var ls unix.Stat_t
	if unix.Fstat(int(lease.Fd()), &ls) != nil || ls.Mode != unix.S_IFREG|0600 || ls.Uid != 0 || ls.Nlink != 1 || ls.Size != 0 {
		t.Fatal("unexpected private lease identity")
	}
	var challenge [32]byte
	var grant [1]byte
	if !notifyProbeHeld(lease, parent) || !notifyProbeWrite(c, []byte(id)) || !notifyProbeRead(c, challenge[:]) ||
		notifyProbeLock(lease, unix.F_WRLCK) != nil || !notifyProbeWrite(c, challenge[:]) ||
		!notifyProbeRead(c, grant[:]) || grant[0] != 1 || !notifyProbeWrite(c, []byte{2}) {
		t.Fatal("private notify admission failed")
	}
	notify, err := net.DialTimeout("unixgram", endpoint, time.Second)
	if err != nil {
		t.Fatal("manager notify socket unavailable")
	}
	defer notify.Close()
	if notify.SetWriteDeadline(time.Now().Add(time.Second)) != nil || !notifyProbeWrite(notify, []byte("READY=1")) {
		t.Fatal("cannot send readiness")
	}
	// The manager must stop this process and release the lease. Its own
	// RuntimeMaxSec is shorter than this fallback and the child test timeout.
	time.Sleep(35 * time.Second)
	t.Fatal("temporary service outlived its manager deadline")
}

// Query the private fixture by its real identity. No mapping to an installed
// helper name, release, policy or observation is permitted here.
func notifyProbeShow(ctx context.Context, name, fields string) map[string]string {
	raw, err := command(ctx, "/usr/bin/systemctl", "show", name, "--all", "--no-pager", "--property="+fields)
	if err != nil || len(raw) == 0 || len(raw) > 4096 || raw[len(raw)-1] != '\n' {
		return nil
	}
	v := make(map[string]string)
	for line := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n") {
		k, value, ok := strings.Cut(line, "=")
		if _, dup := v[k]; !ok || dup {
			return nil
		}
		v[k] = value
	}
	if len(v) != 1+strings.Count(fields, ",") {
		return nil
	}
	for key := range strings.SplitSeq(fields, ",") {
		if _, ok := v[key]; !ok {
			return nil
		}
	}
	return v
}

func notifyProbeIdle(v map[string]string) bool {
	return v["ActiveState"] == "inactive" && v["SubState"] == "dead" && v["MainPID"] == "0" && v["Job"] == ""
}

// Called only after TestUpgradeActivatingDisposableVM has verified the clean
// guest, launch identity, account, namespaces and service manager.
func probeGatedNotify(t *testing.T) {
	const ctl = "/usr/bin/systemctl"
	exe, err := os.Executable()
	var fs unix.Statfs_t
	var image, self unix.Stat_t
	if err != nil || !regexp.MustCompile("^/[a-zA-Z0-9._/-]+$").MatchString(exe) || filepath.Clean(exe) != exe ||
		unix.Statfs(exe, &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 || unix.Stat(exe, &image) != nil ||
		unix.Stat("/proc/self/exe", &self) != nil || interruptedStamp(self) != interruptedStamp(image) {
		t.Fatal("run the pinned probe directly from read-only executable media")
	}
	var token [16]byte
	rand.Read(token[:])
	suffix := hex.EncodeToString(token[:])
	base := "notifyprobe" + suffix
	name := base + ".service"
	path := "/run/systemd/system/" + name
	leasePath := "/run/" + base + ".lease"
	args := strings.Join([]string{os.Getenv("SHAPEBOX_TEST_VM_UUID"), os.Getenv("SHAPEBOX_TEST_VM_BOOT_ID"), os.Getenv("SHAPEBOX_TEST_VM_NONCE"), suffix, strconv.Itoa(os.Getpid())}, " ")
	unit := `[Unit]
StartLimitIntervalSec=5min
StartLimitBurst=1
[Service]
Type=notify
NotifyAccess=main
User=root
Group=61002
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX
Restart=no
KillMode=control-group
TimeoutStartSec=20s
TimeoutStopSec=5s
RuntimeMaxSec=25s
ExecStart=` + exe + " -test.run=^TestActivationNotifyPeer$$ -test.timeout=50s -- notifyprobe-v1 " + args + "\n"
	listener, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: "@" + base, Net: "unixpacket"})
	if err != nil {
		t.Fatal("cannot create private notification gate")
	}
	defer listener.Close()
	gate := &notifyProbeGate{listener: listener}
	lease, err := os.OpenFile(leasePath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal("cannot create private test lease")
	}
	defer lease.Close()
	same := func(f *os.File) bool {
		a, e1 := f.Stat()
		b, e2 := os.Lstat(f.Name())
		return e1 == nil && e2 == nil && b.Mode().IsRegular() && os.SameFile(a, b)
	}
	if notifyProbeLock(lease, unix.F_WRLCK) != nil {
		t.Fatal("cannot take private test lease")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal("cannot create exclusive notify unit")
	}
	defer f.Close()
	read := func(ctx context.Context) map[string]string {
		const fields = "Id,FragmentPath,DropInPaths,LoadState,Type,NotifyAccess,User,Group,Restart,KillMode,StartLimitBurst,StartLimitIntervalUSec,ActiveState,SubState,MainPID,ControlPID,ControlGroup,InvocationID,Job,NRestarts,NeedDaemonReload"
		v := notifyProbeShow(ctx, name, fields)
		if !same(f) || !same(lease) || v["Id"] != name || v["FragmentPath"] != path || v["DropInPaths"] != "" || v["LoadState"] != "loaded" ||
			v["Type"] != "notify" || v["NotifyAccess"] != "main" || v["User"] != "root" || v["Group"] != "61002" || v["Restart"] != "no" ||
			v["KillMode"] != "control-group" || v["StartLimitBurst"] != "1" || v["StartLimitIntervalUSec"] != "5min" ||
			v["ControlPID"] != "0" || v["NRestarts"] != "0" || v["NeedDaemonReload"] != "no" {
			return nil
		}
		raw, err := boundedMemoryRead(path)
		if err != nil || string(raw) != unit {
			return nil
		}
		return v
	}
	var accepted upgradeHelperProcess
	defer func() {
		// Keep the entire fixture for guest disposal on uncertain ownership,
		// failed stop, or an unverified cgroup. Never target a replacement.
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if t.Failed() {
			diagnostic, done := context.WithTimeout(ctx, 2*time.Second)
			raw, _ := command(diagnostic, ctl, "show", name, "--all", "--no-pager", "--property=ActiveState,SubState,MainPID,Result,ExecMainCode,ExecMainStatus,Job,NRestarts")
			done()
			logActivationFields(t, raw)
		}
		v := read(ctx)
		if v == nil {
			t.Error("temporary unit ownership uncertain")
			return
		}
		if !notifyProbeIdle(v) {
			if gate.invocation == "" || v["InvocationID"] != gate.invocation || v["MainPID"] != strconv.Itoa(gate.pid) || v["ControlGroup"] != "/system.slice/"+name {
				t.Error("temporary invocation changed or unverified")
				return
			}
			if _, err := command(ctx, ctl, "stop", name); err != nil {
				t.Error("temporary service stop failed")
				return
			}
		}
		if !notifyProbeIdle(read(ctx)) || !probeGroupUnpopulated(name) || notifyProbeLock(lease, unix.F_WRLCK) != nil ||
			!same(f) || !same(lease) || os.Remove(path) != nil || os.Remove(leasePath) != nil {
			t.Error("temporary service cleanup unverified")
			return
		}
		if _, err := command(ctx, ctl, "daemon-reload"); err != nil {
			t.Error("temporary unit removal reload failed")
			return
		}
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			t.Error("temporary unit still present")
		}
		if _, e := os.Lstat(leasePath); !os.IsNotExist(e) {
			t.Error("test lease still present")
		}
	}()
	if n, err := f.WriteString(unit); err != nil || n != len(unit) || f.Sync() != nil {
		t.Fatal("temporary unit write failed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := command(ctx, ctl, "daemon-reload"); err != nil || !notifyProbeIdle(read(ctx)) || !probeGroupUnpopulated(name) {
		t.Fatal("cannot verify inactive temporary unit")
	}

	// Sample the real manager and procfs both before and after the unit takes
	// the lease, and once more after systemctl reports readiness.
	inspect := func(step context.Context, pid int, running bool) (upgradeHelperProcess, activatingHelper, error) {
		var p upgradeHelperProcess
		var a activatingHelper
		v := read(step)
		number := strconv.Itoa(pid)
		group := "/system.slice/" + name
		if pid <= 1 || v["MainPID"] != number || v["InvocationID"] != gate.invocation || v["ControlGroup"] != group {
			return p, a, ErrRecoveryRequired
		}
		if running {
			if v["ActiveState"] != "active" || v["SubState"] != "running" || v["Job"] != "" {
				return p, a, ErrRecoveryRequired
			}
		} else {
			id, err := strconv.ParseUint(v["Job"], 10, 32)
			if v["ActiveState"] != "activating" || v["SubState"] != "start" || err != nil || id == 0 || strconv.FormatUint(id, 10) != v["Job"] {
				return p, a, ErrRecoveryRequired
			}
			job := notifyProbeShow(step, v["Job"], "Id,Unit,JobType,State")
			if job["Id"] != v["Job"] || job["Unit"] != name || job["JobType"] != "start" || job["State"] != "running" {
				return p, a, ErrRecoveryRequired
			}
		}
		proc := "/proc/" + number
		stat, e1 := boundedMemoryRead(proc + "/stat")
		status, e2 := boundedMemoryRead(proc + "/status")
		start, e3 := upgradeHelperStart(pid, stat, status)
		membership, e4 := boundedMemoryRead(proc + "/cgroup")
		members, e5 := boundedMemoryRead("/sys/fs/cgroup" + group + "/cgroup.procs")
		var st unix.Stat_t
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || string(membership) != "0::"+group+"\n" || string(members) != number+"\n" ||
			unix.Stat(proc+"/exe", &st) != nil || interruptedStamp(st) != interruptedStamp(image) || upgradeReviewExpired(step) {
			return p, a, ErrRecoveryRequired
		}
		p = upgradeHelperProcess{pid: pid, start: start, executable: interruptedStamp(st)}
		a.unit = upgradeUnitObservation{
			ServiceState: ServiceState{LoadState: v["LoadState"], ActiveState: v["ActiveState"], SubState: v["SubState"], FragmentPath: v["FragmentPath"], MainPID: pid},
			control:      group, invocation: v["InvocationID"],
		}
		a.job = v["Job"]
		return p, a, nil
	}
	passes := 0
	handoff := activationHandoff{
		stamp: interruptedStamp(image),
		observe: func(step context.Context, pid int) (upgradeHelperProcess, activatingHelper, error) {
			passes++
			return inspect(step, pid, false)
		},
		release: func(context.Context) error {
			if passes != 1 || !same(lease) {
				return ErrRecoveryRequired
			}
			return notifyProbeLock(lease, unix.F_UNLCK)
		},
		accept: func(step context.Context, p upgradeHelperProcess, id string) error {
			if passes != 2 || id != gate.invocation || !same(lease) || !notifyProbeHeld(lease, p.pid) || upgradeReviewExpired(step) {
				return ErrRecoveryRequired
			}
			accepted = p
			return nil
		},
	}
	run := func(step context.Context) error {
		_, err := runBoundedServiceCommand(step, ctl, "--job-mode=fail", "start", name)
		return err
	}
	if handoff.dispatch(ctx, gate, run) != nil || passes != 2 || !gate.admitted || !gate.closed || gate.aborted || !accepted.pinned() {
		t.Fatalf("notify admission failed (observations %d, admitted %t, aborted %t)", passes, gate.admitted, gate.aborted)
	}
	active, _, err := inspect(ctx, accepted.pid, true)
	if err != nil || active != accepted || !notifyProbeHeld(lease, accepted.pid) || upgradeReviewExpired(ctx) {
		t.Fatal("readiness did not preserve the admitted process and lease")
	}
}
