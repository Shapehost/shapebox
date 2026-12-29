package serviceinstall

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

// The two independently hashed executables must be siblings on the same
// read-only medium. Do not select a peer from the search path or a unit.
func notifyPeerImage() (string, unix.Stat_t, error) {
	var zero, issuer, peer unix.Stat_t
	exe, err := os.Executable()
	if err != nil || !regexp.MustCompile("^/[a-zA-Z0-9._/-]+$").MatchString(exe) || filepath.Clean(exe) != exe || filepath.Base(exe) != "serviceinstall.test" {
		return "", zero, ErrRecoveryRequired
	}
	path := filepath.Join(filepath.Dir(exe), "hostruntime.test")
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", zero, ErrRecoveryRequired
	}
	defer f.Close()
	var fs unix.Statfs_t
	if unix.Stat("/proc/self/exe", &issuer) != nil || unix.Fstat(int(f.Fd()), &peer) != nil || peer.Dev != issuer.Dev || peer.Ino == issuer.Ino ||
		unix.Fstatfs(int(f.Fd()), &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 || fs.Flags&unix.ST_NOEXEC != 0 ||
		peer.Mode&unix.S_IFMT != unix.S_IFREG || peer.Mode&0111 == 0 || peer.Size <= 0 || peer.Size > 512<<20 {
		return "", zero, ErrRecoveryRequired
	}
	h := sha256.New()
	var named unix.Stat_t
	if n, err := io.Copy(h, io.LimitReader(f, peer.Size+1)); err != nil || n != peer.Size ||
		hex.EncodeToString(h.Sum(nil)) != os.Getenv("SHAPEBOX_TEST_FLEET_PEER_SHA256") ||
		unix.Lstat(path, &named) != nil || interruptedStamp(peer) != interruptedStamp(named) {
		return "", zero, ErrRecoveryRequired
	}
	return path, peer, nil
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
	exe, image, err := notifyPeerImage()
	if err != nil {
		t.Fatal("run both pinned probes directly from read-only executable media")
	}
	const leasePath = "/run/shapebox-fleet-identity.lock"
	const gatePath = "/run/shapebox-fleet-start.sock"
	absent := func(path string) bool { _, err := os.Lstat(path); return os.IsNotExist(err) }
	var fs unix.Statfs_t
	if unix.Statfs("/run", &fs) != nil || fs.Type != unix.TMPFS_MAGIC || !absent(gatePath) || !absent(leasePath) {
		t.Fatal("expected a disposable /run with no fleet lease or start gate")
	}
	lease, err := os.OpenFile(leasePath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal("cannot create an exclusive guest fleet lease")
	}
	defer lease.Close()
	var lock unix.Stat_t
	if unix.Fstat(int(lease.Fd()), &lock) != nil || lock.Uid != 0 || lock.Gid != 0 || lock.Mode != unix.S_IFREG|0600 || lock.Nlink != 1 || lock.Size != 0 || lock.Ino == 0 {
		t.Fatal("unexpected guest lease")
	}
	limits := hostruntime.FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: 1, MemoryMiB: 1024, DiskMiB: 1024}
	pin, err := hostruntime.PinFleetHandoff(limits)
	if err != nil {
		t.Fatal("cannot pin guest fleet lease")
	}
	defer func() {
		if pin != nil && pin.Close() != nil {
			t.Error("could not retire fleet pin")
		}
	}()
	var token [16]byte
	rand.Read(token[:])
	suffix := hex.EncodeToString(token[:])
	base := "notifyprobe" + suffix
	name := base + ".service"
	path := "/run/systemd/system/" + name
	args := strings.Join([]string{os.Getenv("SHAPEBOX_TEST_VM_UUID"), os.Getenv("SHAPEBOX_TEST_VM_BOOT_ID"), os.Getenv("SHAPEBOX_TEST_VM_NONCE"), suffix, strconv.Itoa(os.Getpid()), strconv.FormatUint(lock.Ino, 10)}, " ")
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
ExecStart=` + exe + " -test.run=^TestFleetNotifyDisposablePeer$$ -test.timeout=50s -- notifyprobe-v2 " + args + "\n"
	var invocation string
	var observedPID int
	same := func(f *os.File) bool {
		a, e1 := f.Stat()
		b, e2 := os.Lstat(f.Name())
		return e1 == nil && e2 == nil && b.Mode().IsRegular() && os.SameFile(a, b)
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
			if invocation == "" || v["InvocationID"] != invocation || v["MainPID"] != strconv.Itoa(observedPID) || v["ControlGroup"] != "/system.slice/"+name {
				t.Error("temporary invocation changed or unverified")
				return
			}
			if _, err := command(ctx, ctl, "stop", name); err != nil {
				t.Error("temporary service stop failed")
				return
			}
		}
		if !notifyProbeIdle(read(ctx)) || !probeGroupUnpopulated(name) || !absent(gatePath) || !same(f) || !same(lease) || pin.ClaimFleet() != nil {
			t.Error("temporary service stop or fleet lease unverified")
			return
		}
		err := pin.Close()
		pin = nil
		if err != nil || !same(f) || !same(lease) || os.Remove(path) != nil || os.Remove(leasePath) != nil {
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
		if pid <= 1 || v["MainPID"] != number || !upgradeID.MatchString(v["InvocationID"]) || v["InvocationID"] == strings.Repeat("0", 32) || v["ControlGroup"] != group {
			return p, a, ErrRecoveryRequired
		}
		if invocation == "" && !running {
			observedPID, invocation = pid, v["InvocationID"]
		}
		if pid != observedPID || v["InvocationID"] != invocation {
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
	window := upgradeFleetWindow{pin: pin}
	window.authority = func(step context.Context) error {
		// Restrict ownership checks to the new disposable fixture. They do
		// not grant exclusive control over an installed service manager.
		if !same(f) || !same(lease) || (accepted.pinned() && !accepted.holdsFleet(step, pin.HeldBy)) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if err := window.stop(ctx, func(step context.Context) error {
		if !notifyProbeIdle(read(step)) || !probeGroupUnpopulated(name) || !absent(gatePath) {
			return ErrRecoveryRequired
		}
		return nil
	}); err != nil {
		t.Fatal("cannot claim the initial guest fleet lease")
	}
	live := func(step context.Context) bool { return !upgradeReviewExpired(step) }
	err = window.start(ctx, live, func(current context.Context, release func(context.Context) error) error {
		gate, err := pin.BeginStartGate()
		if err != nil {
			return ErrRecoveryRequired
		}
		handoff := activationHandoff{
			stamp: interruptedStamp(image),
			observe: func(step context.Context, pid int) (upgradeHelperProcess, activatingHelper, error) {
				passes++
				return inspect(step, pid, false)
			},
			release: release,
			accept: func(step context.Context, p upgradeHelperProcess, id string) error {
				if passes != 2 || id != invocation || window.held {
					return ErrRecoveryRequired
				}
				accepted = p
				return window.check(step)
			},
		}
		return handoff.dispatch(current, gate, func(step context.Context) error {
			_, err := runBoundedServiceCommand(step, ctl, "--job-mode=fail", "start", name)
			return err
		})
	})
	if err != nil || passes != 2 || window.held || !absent(gatePath) || !accepted.pinned() {
		t.Fatalf("notify admission failed (observations %d, lease retained %t)", passes, window.held)
	}
	active, _, err := inspect(ctx, accepted.pid, true)
	if err != nil || active != accepted || window.check(ctx) != nil {
		t.Fatal("readiness did not preserve the admitted process and fleet lease")
	}
}
