//go:build linux

package serviceinstall

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// ins45Run runs inside a node unit's sandbox as the agent would. It prints
// every read-write mount at or below /run, tries to create a file in /run,
// /run/lock and the helper's runtime directory, connects to the helper socket
// (SHAPEBOX_INS45_RUN_SOCKET) and reads a credential, each answer "ok" or the
// errno.
func ins45Run() {
	answer := func(e error) string {
		if e == nil {
			return "ok"
		}
		var errno unix.Errno
		if errors.As(e, &errno) {
			return unix.ErrnoName(errno)
		}
		return strings.ReplaceAll(e.Error(), " ", "_")
	}
	top := map[string]string{}
	var order []string
	mi, _ := os.ReadFile("/proc/self/mountinfo")
	for _, l := range strings.Split(string(mi), "\n") {
		f := strings.Fields(l)
		if len(f) < 6 || (f[4] != "/run" && !strings.HasPrefix(f[4], "/run/")) {
			continue
		}
		if _, ok := top[f[4]]; !ok {
			order = append(order, f[4])
		}
		top[f[4]] = f[5]
	}
	for _, point := range order {
		state := "ro"
		if strings.Contains(","+top[point]+",", ",rw,") {
			state = "writable"
		}
		fmt.Printf("%srun-mount %s %s %s\n", ins42ProbeMarker, state, point, top[point])
	}
	socket := os.Getenv(ins45RunSocket)
	for _, dir := range []string{"/run", "/run/lock", filepath.Dir(socket)} {
		path := filepath.Join(dir, fmt.Sprintf("ins45-%d", os.Getpid()))
		fd, e := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
		if e == nil {
			unix.Close(fd)
			unix.Unlink(path)
		}
		fmt.Printf("%srun-create %s %s\n", ins42ProbeMarker, dir, answer(e))
	}
	// The agent's helper connection: a Unix-socket connect below a
	// read-only /run.
	c, e := net.DialTimeout("unix", socket, 5*time.Second)
	if e == nil {
		b := make([]byte, 1)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, e = c.Read(b)
		c.Close()
	}
	fmt.Printf("%srun-connect %s\n", ins42ProbeMarker, answer(e))
	// The agent's configuration and trust come from its credentials
	// directory below /run/credentials.
	cred := filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), "probe")
	b, e := os.ReadFile(cred)
	if e == nil && string(b) != "ins45" {
		e = errors.New("unexpected-content")
	}
	fmt.Printf("%srun-credential %s %s\n", ins42ProbeMarker, cred, answer(e))
	fmt.Printf("%srun done\n", ins42ProbeMarker)
	os.Exit(0)
}

// INS-45 with a real systemd. Under the node unit's exact sandbox, as UID
// 61002, with LoadCredential= as the unit has it:
//
//   - no mount at or below /run is read-write, and creating a file in /run,
//     the world-writable /run/lock and the helper's runtime directory fails
//     with EROFS;
//   - a connect to a listening helper socket at
//     /run/shapebox-helper/helper.sock (directory root:61002 0750, socket
//     root:61002 0660, as the helper unit and localhelper make them) works,
//     and so does reading a credential from $CREDENTIALS_DIRECTORY.
//
// The control is the same unit without the INS-45 lines: /run must be
// read-write and /run/lock writable there, or the fixture cannot see what
// ReadOnlyPaths=/run closes; the agent's connect and credential read work
// there too.
//
// systemd mounts a unit's credentials directory from a helper process whose
// mount reaches PID 1 only by mount propagation, so the fixture's root must
// be a shared mount, as on a host. Docker makes a container's root private:
// run "mount --make-rshared /" in the container first.
func TestNodeUnitRunIsReadOnly(t *testing.T) {
	requireDisposableSystemd(t)
	if !rootMountShared(t) {
		t.Fatal("the fixture's / is not a shared mount, so systemd cannot set up a unit's credentials directory: run mount --make-rshared / in the container first")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	tag := ins42Tag()
	probeDir := "/opt/shapebox-ins45-" + tag
	ins42Mkdir(t, probeDir, 0755, 0, 0)
	t.Cleanup(func() { os.RemoveAll(probeDir) })
	probe := filepath.Join(probeDir, "probe")
	copyExecutable(t, probe)
	data := ins42Dirs(t, tag)
	cred := filepath.Join(data, "credential")
	if e := os.WriteFile(cred, []byte("ins45"), 0600); e != nil {
		t.Fatal(e)
	}

	// /run/lock as hosts have it: world-writable and sticky.
	if info, e := os.Stat("/run/lock"); errors.Is(e, os.ErrNotExist) {
		ins42Mkdir(t, "/run/lock", 0o777|os.ModeSticky, 0, 0)
		t.Cleanup(func() { os.Remove("/run/lock") })
	} else if e != nil || info.Mode().Perm() != 0o777 || info.Mode()&os.ModeSticky == 0 {
		t.Fatalf("/run/lock is not 1777 in this fixture: %v %v", info.Mode(), e)
	}
	// The helper's runtime directory and socket.
	helperDir := "/run/shapebox-helper"
	if _, e := os.Lstat(helperDir); e == nil {
		t.Fatalf("%s exists: not a disposable fixture", helperDir)
	}
	ins42Mkdir(t, helperDir, 0750, 0, int(GID))
	t.Cleanup(func() { os.RemoveAll(helperDir) })
	socket := filepath.Join(helperDir, "helper.sock")
	l, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	if e = os.Chown(socket, 0, int(GID)); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(socket, 0660); e != nil {
		t.Fatal(e)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("x"))
			c.Close()
		}
	}()

	p := fixturePlan()
	p.Config.Installer.DataDir = data
	p = sealFixture(p)
	current := shippedUnit{"serviceinstall-node", p.NodeUnit}
	control := shippedUnit{"serviceinstall-node-pre-ins45", preINS45NodeUnit(t, p.NodeUnit)}
	for i, u := range []shippedUnit{current, control} {
		t.Run(u.name, func(t *testing.T) {
			installAt(t, unitExecPath(t, u), probe)
			args := []string{"--wait", "--pipe", "--quiet", "--collect", "--unit", fmt.Sprintf("shapebox-ins45-%s-%d", tag, i), "-p", "Type=exec",
				"-E", ins42ProbeEnv + "=run", "-E", ins45RunSocket + "=" + socket, "-p", "LoadCredential=probe:" + cred}
			args = append(args, unitSandboxProperties(t, u)...)
			args = append(args, unitExecPath(t, u), "-test.run=^TestINS42Openat2Probe$")
			out, e := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput()
			if e != nil || !strings.Contains(string(out), ins42ProbeMarker+"run done") {
				t.Fatalf("%s: run probe: %v (203/EXEC here: build the test binary with CGO_ENABLED=0)\n%s", u.name, e, out)
			}
			t.Logf("%s:\n%s", u.name, out)
			writable := map[string]bool{}
			create := map[string]string{}
			var connect, credential string
			for _, line := range strings.Split(string(out), "\n") {
				rest, ok := strings.CutPrefix(line, ins42ProbeMarker)
				if !ok {
					continue
				}
				f := strings.Fields(rest)
				switch {
				case len(f) >= 3 && f[0] == "run-mount" && f[1] == "writable":
					writable[f[2]] = true
				case len(f) == 3 && f[0] == "run-create":
					create[f[1]] = f[2]
				case len(f) == 2 && f[0] == "run-connect":
					connect = f[1]
				case len(f) == 3 && f[0] == "run-credential":
					credential = f[2]
				}
			}
			if connect != "ok" || credential != "ok" {
				t.Errorf("%s: the agent's helper connect answered %q and its credential read %q, want ok", u.name, connect, credential)
			}
			if u.name == current.name {
				for point := range writable {
					t.Errorf("%s: %s is mounted read-write", u.name, point)
				}
				for _, dir := range []string{"/run", "/run/lock", helperDir} {
					if create[dir] != "EROFS" {
						t.Errorf("%s: creating a file in %s answered %q, want EROFS", u.name, dir, create[dir])
					}
				}
				return
			}
			if !writable["/run"] || create["/run/lock"] != "ok" {
				t.Fatalf("%s: the control should leave /run read-write and /run/lock writable (MountAPIVFS=), have writable=%v create=%v: the fixture cannot see what ReadOnlyPaths=/run closes", u.name, writable, create)
			}
		})
	}
}

// rootMountShared reports whether "/" in PID 1's mount namespace has shared
// propagation (a "shared:N" optional field in its mountinfo line).
func rootMountShared(t *testing.T) bool {
	t.Helper()
	mi, e := os.ReadFile("/proc/1/mountinfo")
	if e != nil {
		t.Fatal(e)
	}
	shared := false
	for _, l := range strings.Split(string(mi), "\n") {
		f := strings.Fields(l)
		if len(f) < 7 || f[4] != "/" {
			continue
		}
		shared = false
		for _, opt := range f[6:] {
			if opt == "-" {
				break
			}
			shared = shared || strings.HasPrefix(opt, "shared:")
		}
	}
	return shared
}
