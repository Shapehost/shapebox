package hostruntime

import (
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

// Only the opted-in serviceinstall probe on a fresh KVM guest starts
// this test as a transient notify peer. Never create an installation,
// launch a fleet or supply an alternate lock or socket path here.
func TestFleetNotifyDisposablePeer(t *testing.T) {
	a := flag.Args()
	if len(a) == 0 || a[0] != "notifyprobe-v2" {
		t.Skip("disposable guest peer only")
	}
	hex32 := regexp.MustCompile("^[0-9a-f]{32}$")
	v4 := regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
	if len(a) != 7 || !v4.MatchString(a[1]) || !v4.MatchString(a[2]) || a[1] == a[2] ||
		!hex32.MatchString(a[3]) || a[3] == strings.Repeat("0", 32) || !hex32.MatchString(a[4]) ||
		os.Getppid() != 1 || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 61002 || os.Getegid() != 61002 {
		t.Fatal("unexpected notify peer launch")
	}
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("cannot read disposable guest identity")
		}
		return string(b)
	}
	const endpoint = "/run/systemd/notify"
	devices, err := os.ReadDir("/sys/class/net")
	if err != nil || len(devices) != 1 || devices[0].Name() != "lo" || read("/proc/1/comm") != "systemd\n" ||
		strings.ToLower(read("/sys/class/dmi/id/product_uuid")) != a[1]+"\n" ||
		read("/proc/sys/kernel/random/boot_id") != a[2]+"\n" || read("/sys/class/dmi/id/product_serial") != "sb-activation-"+a[3]+"\n" ||
		read("/proc/self/cgroup") != "0::/system.slice/notifyprobe"+a[4]+".service\n" ||
		!hex32.MatchString(os.Getenv("INVOCATION_ID")) || os.Getenv("NOTIFY_SOCKET") != endpoint {
		t.Fatal("unexpected guest, service or boot")
	}
	for _, ns := range []string{"mnt", "pid", "net"} {
		here, e1 := os.Stat("/proc/self/ns/" + ns)
		init, e2 := os.Stat("/proc/1/ns/" + ns)
		if e1 != nil || e2 != nil || !os.SameFile(here, init) {
			t.Fatal("unexpected namespace")
		}
	}
	parent, err := strconv.Atoi(a[5])
	exe, e := os.Executable()
	var fs unix.Statfs_t
	if err != nil || e != nil || parent <= 1 || strconv.Itoa(parent) != a[5] ||
		filepath.Base(exe) != "hostruntime.test" || unix.Statfs(exe, &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 {
		t.Fatal("unexpected peer media")
	}
	caller, e1 := os.Stat("/proc/" + a[5] + "/exe")
	pin, e2 := os.Lstat(filepath.Join(filepath.Dir(exe), "serviceinstall.test"))
	if e1 != nil || e2 != nil || !pin.Mode().IsRegular() || !os.SameFile(caller, pin) {
		t.Fatal("unexpected installer process")
	}
	// The launcher created this empty lease exclusively and holds the
	// matching gate. Stop before fleetIdentityLock on any other input.
	var st unix.Stat_t
	if unix.Statfs("/run", &fs) != nil || fs.Type != unix.TMPFS_MAGIC ||
		unix.Lstat(fleetIdentityPath, &st) != nil || st.Uid != 0 || st.Gid != 0 || st.Mode != unix.S_IFREG|0600 ||
		st.Size != 0 || st.Nlink != 1 || strconv.FormatUint(st.Ino, 10) != a[6] {
		t.Fatal("unexpected fleet identity lease")
	}
	socket, stamp, err := fleetStartSocket()
	if err != nil || socket < 0 {
		t.Fatal("the installer must already be waiting")
	}
	defer unix.Close(socket)
	limits := FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: 1, MemoryMiB: 1024, DiskMiB: 1024}
	if !stamp.current() || !limits.Valid() {
		t.Fatal("changed start gate")
	}
	lease, err := fleetIdentityLock(limits)
	if err != nil {
		t.Fatal("fleet admission failed")
	}
	defer lease.Close()
	var opened unix.Stat_t
	if unix.Fstat(int(lease.Fd()), &opened) != nil || opened.Dev != st.Dev || opened.Ino != st.Ino || !fleetIdentityIntact(lease, limits) {
		t.Fatal("lost the original fleet lease")
	}
	notify, err := net.DialTimeout("unixgram", endpoint, time.Second)
	if err != nil {
		t.Fatal("manager notify socket unavailable")
	}
	defer notify.Close()
	if notify.SetWriteDeadline(time.Now().Add(time.Second)) != nil {
		t.Fatal("cannot bound readiness notification")
	}
	if n, err := notify.Write([]byte("READY=1")); err != nil || n != len("READY=1") {
		t.Fatal("cannot send readiness")
	}
	// PID 1 stops the peer before RuntimeMaxSec. A process exit releases
	// the real flock. No test code releases it on the successful path.
	time.Sleep(35 * time.Second)
	t.Fatal("temporary service outlived its manager deadline")
}
