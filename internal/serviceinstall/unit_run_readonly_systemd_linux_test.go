//go:build linux

package serviceinstall

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// ins45RunCreate names, space-separated, the directories ins45Run tries to
// create a file in.
const ins45RunCreate = "SHAPEBOX_INS45_RUN_CREATE"

// ins45Run runs inside a unit's sandbox as the service would. It prints
// every read-write mount at or below /run, tries to create a file in each
// directory of SHAPEBOX_INS45_RUN_CREATE (space-separated), connects to the
// Unix socket SHAPEBOX_INS45_RUN_SOCKET (the node agent's helper socket, or a
// local PostgreSQL socket for the packaged units) and reads the credential
// "probe" when the unit has a credentials directory, each answer "ok" or the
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
	if err := ins45RunMounts(os.Stdout, selfProbeMounts()); err != nil {
		failUnitProbeMounts(err)
	}
	socket := os.Getenv(ins45RunSocket)
	for _, dir := range strings.Fields(os.Getenv(ins45RunCreate)) {
		path := filepath.Join(dir, fmt.Sprintf("ins45-%d", os.Getpid()))
		fd, e := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
		if e == nil {
			unix.Close(fd)
			unix.Unlink(path)
		}
		fmt.Printf("%srun-create %s %s\n", ins42ProbeMarker, dir, answer(e))
	}
	// The agent's helper connection (or the control plane's local
	// PostgreSQL connection): a Unix-socket connect below a read-only /run.
	c, e := net.DialTimeout("unix", socket, 5*time.Second)
	if e == nil {
		b := make([]byte, 1)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, e = c.Read(b)
		c.Close()
	}
	fmt.Printf("%srun-connect %s\n", ins42ProbeMarker, answer(e))
	// The agent's configuration and trust come from its credentials
	// directory below /run/credentials. The packaged units load none.
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		cred := filepath.Join(dir, "probe")
		b, e := os.ReadFile(cred)
		if e == nil && string(b) != "ins45" {
			e = errors.New("unexpected-content")
		}
		fmt.Printf("%srun-credential %s %s\n", ins42ProbeMarker, cred, answer(e))
	}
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

	ins45RunLock(t)
	// The helper's runtime directory and socket.
	helperDir := "/run/shapebox-helper"
	if _, e := os.Lstat(helperDir); e == nil {
		t.Fatalf("%s exists: not a disposable fixture", helperDir)
	}
	ins42Mkdir(t, helperDir, 0750, 0, int(GID))
	t.Cleanup(func() { os.RemoveAll(helperDir) })
	socket := filepath.Join(helperDir, "helper.sock")
	ins45Listen(t, socket, int(GID), 0660)

	p := fixturePlan()
	p.Config.Installer.DataDir = data
	p = sealFixture(p)
	current := shippedUnit{"serviceinstall-node", p.NodeUnit}
	control := shippedUnit{"serviceinstall-node-pre-ins45", preINS45NodeUnit(t, p.NodeUnit)}
	for i, u := range []shippedUnit{current, control} {
		t.Run(u.name, func(t *testing.T) {
			installAt(t, unitExecPath(t, u), probe)
			args := []string{"--wait", "--pipe", "--quiet", "--collect", "--unit", fmt.Sprintf("shapebox-ins45-%s-%d", tag, i), "-p", "Type=exec",
				"-E", ins42ProbeEnv + "=run", "-E", ins45RunSocket + "=" + socket, "-E", ins45RunCreate + "=/run /run/lock " + helperDir,
				"-p", "LoadCredential=probe:" + cred}
			args = append(args, unitSandboxProperties(t, u)...)
			args = append(args, unitExecPath(t, u), "-test.run=^TestINS42Openat2Probe$")
			out, e := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput()
			if e != nil || !strings.Contains(string(out), ins42ProbeMarker+"run done") {
				t.Fatalf("%s: run probe: %v (203/EXEC here: build the test binary with CGO_ENABLED=0)\n%s", u.name, e, out)
			}
			t.Logf("%s:\n%s", u.name, out)
			writable, create, connect, credential := ins45ParseRun(string(out))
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

// INS-45 for the packaged control-plane units, with a real systemd. Both run
// as shapebox-cp under ProtectSystem=strict with ProtectKernelTunables= and
// ProtectControlGroups=, so before INS-45 they had /run read-write like the
// node unit. Neither owns anything below /run: no RuntimeDirectory=, socket,
// lock or pid file (the control plane writes nothing to the file system; the
// backup job writes only its StateDirectory= and the optional metrics
// directory, and its pg_dump and pg_restore only connect). So the units set
// ReadOnlyPaths=/run and no ReadWritePaths= below it. Under each unit's exact
// sandbox, with the probe at its ExecStart path, as shapebox-cp:
//
//   - no mount at or below /run is read-write, and creating a file in /run and
//     the world-writable /run/lock fails with EROFS;
//   - a connect to a local PostgreSQL socket below /run (directory root 0755,
//     socket 0777, like /run/postgresql/.s.PGSQL.5432) works;
//   - the backup unit still creates files in its state directory and the
//     metrics directory.
//
// The control is each unit without ReadOnlyPaths=/run: /run must be
// read-write there and /run/lock writable. A third variant adds
// RuntimeDirectory=, as an operator drop-in might: systemd must still make
// that directory writable below the read-only /run (the deeper mount wins),
// and nothing else.
func TestPackagedUnitsRunIsReadOnly(t *testing.T) {
	requireDisposableSystemd(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	tag := ins42Tag()
	probeDir := "/opt/shapebox-ins45p-" + tag
	ins42Mkdir(t, probeDir, 0755, 0, 0)
	t.Cleanup(func() { os.RemoveAll(probeDir) })
	probe := filepath.Join(probeDir, "probe")
	copyExecutable(t, probe)
	ins45RunLock(t)

	pgDir := "/run/shapebox-ins45-pg-" + tag
	ins42Mkdir(t, pgDir, 0755, 0, 0)
	t.Cleanup(func() { os.RemoveAll(pgDir) })
	socket := filepath.Join(pgDir, ".s.PGSQL.5432")
	ins45Listen(t, socket, 0, 0777)

	account, e := user.Lookup("shapebox-cp")
	if e != nil {
		t.Fatalf("the fixture lacks the packaged units' account shapebox-cp: %v", e)
	}
	uid, _ := strconv.Atoi(account.Uid)
	gid, _ := strconv.Atoi(account.Gid)
	state, metrics := "/var/lib/shapebox-backup", "/var/lib/shapebox-backup-metrics"
	for _, dir := range []string{state, metrics} {
		if _, e := os.Lstat(dir); e == nil {
			t.Fatalf("%s exists: not a disposable fixture", dir)
		}
	}
	// The metrics directory as the backup runbook creates it.
	ins42Mkdir(t, metrics, 0755, uid, gid)
	t.Cleanup(func() { os.RemoveAll(metrics); os.RemoveAll(state) })
	runtimeDir := "shapebox-ins45-rt-" + tag

	n := 0
	for _, u := range shippedUnits(t) {
		if !strings.HasPrefix(u.name, "packaging-") {
			continue
		}
		if strings.Count(u.text, "\nReadOnlyPaths=/run\n") != 1 {
			t.Fatalf("%s: want ReadOnlyPaths=/run exactly once", u.name)
		}
		var own []string
		if strings.Contains(u.text, "\nStateDirectory=shapebox-backup\n") {
			own = []string{state, metrics}
		}
		control := shippedUnit{u.name + "-pre-ins45", strings.Replace(u.text, "\nReadOnlyPaths=/run\n", "\n", 1)}
		installAt(t, unitExecPath(t, u), probe)
		for _, v := range []struct {
			unit    shippedUnit
			runtime bool
		}{{u, false}, {control, false}, {u, true}} {
			name := v.unit.name
			if v.runtime {
				name += "-runtimedirectory"
			}
			n++
			t.Run(name, func(t *testing.T) {
				dirs := append([]string{"/run", "/run/lock"}, own...)
				args := []string{"--wait", "--pipe", "--quiet", "--collect", "--unit", fmt.Sprintf("shapebox-ins45p-%s-%d", tag, n), "-p", "Type=exec",
					"-E", ins42ProbeEnv + "=run", "-E", ins45RunSocket + "=" + socket}
				args = append(args, unitSandboxProperties(t, v.unit)...)
				if v.runtime {
					args = append(args, "-p", "RuntimeDirectory="+runtimeDir)
					dirs = append(dirs, "/run/"+runtimeDir)
				}
				args = append(args, "-E", ins45RunCreate+"="+strings.Join(dirs, " "), unitExecPath(t, v.unit), "-test.run=^TestINS42Openat2Probe$")
				out, e := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput()
				if e != nil || !strings.Contains(string(out), ins42ProbeMarker+"run done") {
					t.Fatalf("%s: run probe: %v\n%s", name, e, out)
				}
				t.Logf("%s:\n%s", name, out)
				writable, create, connect, credential := ins45ParseRun(string(out))
				if connect != "ok" || credential != "" {
					t.Errorf("%s: the PostgreSQL socket connect answered %q and the credential read %q, want ok and none", name, connect, credential)
				}
				for _, dir := range own {
					if create[dir] != "ok" {
						t.Errorf("%s: creating a file in its own %s answered %q, want ok", name, dir, create[dir])
					}
				}
				if v.unit.name == control.name {
					if !writable["/run"] || create["/run/lock"] != "ok" {
						t.Fatalf("%s: the control should leave /run read-write and /run/lock writable (MountAPIVFS=), have writable=%v create=%v: the fixture cannot see what ReadOnlyPaths=/run closes", name, writable, create)
					}
					return
				}
				for point := range writable {
					if !v.runtime || point != "/run/"+runtimeDir {
						t.Errorf("%s: %s is mounted read-write", name, point)
					}
				}
				for _, dir := range []string{"/run", "/run/lock"} {
					if create[dir] != "EROFS" {
						t.Errorf("%s: creating a file in %s answered %q, want EROFS", name, dir, create[dir])
					}
				}
				if v.runtime && create["/run/"+runtimeDir] != "ok" {
					t.Errorf("%s: creating a file in its RuntimeDirectory= answered %q, want ok", name, create["/run/"+runtimeDir])
				}
			})
		}
	}
	if n != 6 {
		t.Fatalf("ran %d cases, want 6 (two packaged units, three variants each)", n)
	}
}

// ins45RunLock makes sure /run/lock is as hosts have it: world-writable and
// sticky.
func ins45RunLock(t *testing.T) {
	t.Helper()
	if info, e := os.Stat("/run/lock"); errors.Is(e, os.ErrNotExist) {
		ins42Mkdir(t, "/run/lock", 0o777|os.ModeSticky, 0, 0)
		t.Cleanup(func() { os.Remove("/run/lock") })
	} else if e != nil || info.Mode().Perm() != 0o777 || info.Mode()&os.ModeSticky == 0 {
		t.Fatalf("/run/lock is not 1777 in this fixture: %v %v", info.Mode(), e)
	}
}

// ins45ParseRun reads ins45Run's answers: the read-write mounts at or below
// /run, the create answer per directory, the connect answer and the
// credential answer ("" when the unit has no credentials directory).
func ins45ParseRun(out string) (writable map[string]bool, create map[string]string, connect, credential string) {
	writable, create = map[string]bool{}, map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(line, ins42ProbeMarker)
		if !ok {
			continue
		}
		f := strings.Split(rest, " ")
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
	return writable, create, connect, credential
}

// ins45Listen serves a Unix socket at path (mode perm, owned by root:gid)
// that writes one byte to every connection, until the test ends.
func ins45Listen(t *testing.T, path string, gid int, perm os.FileMode) {
	t.Helper()
	l, e := net.Listen("unix", path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	if e = os.Chown(path, 0, gid); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, perm); e != nil {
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
}

// rootMountShared reports whether "/" in PID 1's mount namespace has shared
// propagation (a "shared:N" optional field in its mountinfo line).
func rootMountShared(t *testing.T) bool {
	t.Helper()
	mounts, err := readUnitProbeMounts("/proc/1/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	root, err := mounts.topAt("/")
	if err != nil {
		t.Fatal(err)
	}
	return root.shared
}

func ins45RunMounts(w io.Writer, mounts unitProbeMounts) error {
	for _, point := range mounts.order {
		if point != "/run" && !strings.HasPrefix(point, "/run/") {
			continue
		}
		m, err := mounts.topAt(point)
		if err != nil {
			return err
		}
		opts := m.options
		state := "ro"
		if strings.Contains(","+opts+",", ",rw,") {
			state = "writable"
		}
		fmt.Fprintf(w, "%srun-mount %s %s %s\n", ins42ProbeMarker, state, point, opts)
	}
	return nil
}

func TestINS45MountInfoRun(t *testing.T) {
	const point = "/run/slot\u00a0name"
	raw := "1 0 0:1 / /run rw - tmpfs tmpfs rw\n" +
		"2 1 0:2 / /run ro - tmpfs tmpfs rw\n" +
		"3 2 0:3 / /runner rw - tmpfs tmpfs rw\n" +
		"4 2 0:4 / /run/other ro - tmpfs tmpfs rw\n" +
		"5 2 0:5 /bind\rroot " + point + " rw,noexec - tmpfs tmpfs rw\n"
	mounts, err := parseUnitProbeMounts([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := ins45RunMounts(&out, mounts); err != nil {
		t.Fatal(err)
	}
	out.WriteString(ins42ProbeMarker + "run-create /run EROFS\n")
	out.WriteString(ins42ProbeMarker + "run-connect ok\n")
	out.WriteString(ins42ProbeMarker + "run-credential /run/credentials/probe ok\n")
	writable, create, connect, credential := ins45ParseRun(out.String())
	if len(writable) != 1 || !writable[point] || create["/run"] != "EROFS" || connect != "ok" || credential != "ok" {
		t.Fatalf("writable=%v create=%v connect=%q credential=%q", writable, create, connect, credential)
	}
}

func TestINS45MountInfoSharedRoot(t *testing.T) {
	const shared = "1 0 0:1 /bind\u2028root / rw shared:42 - ext4 root rw\n"
	const private = "2 1 0:2 / / rw - tmpfs shared:42 rw\n"
	for raw, want := range map[string]bool{shared: true, shared + private: false, private + shared: false} {
		mounts, err := parseUnitProbeMounts([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		root, err := mounts.topAt("/")
		if err != nil {
			t.Fatal(err)
		}
		if got := root.shared; got != want {
			t.Errorf("root shared=%t, want %t for %q", got, want, raw)
		}
	}
}

func TestINS45MountInfoAmbiguousTargets(t *testing.T) {
	for _, point := range []string{"/", "/run", "/run/lock", "/runner"} {
		raw := "1 0 0:1 / " + point + " rw shared:1 - ext4 root rw\n" +
			"2 0 0:2 / " + point + " ro - tmpfs tmpfs ro\n"
		if point != "/" {
			raw += "3 0 0:3 / / ro - ext4 root ro\n"
		}
		if point != "/run" {
			raw += "4 3 0:4 / /run rw - tmpfs tmpfs rw\n"
		}
		mounts, err := parseUnitProbeMounts([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mounts.topAt("/"); (err != nil) != (point == "/") {
			t.Errorf("root lookup with duplicate %q: %v", point, err)
		}
		var out strings.Builder
		err = ins45RunMounts(&out, mounts)
		if (err != nil) != (point == "/run" || point == "/run/lock") {
			t.Errorf("run probe with duplicate %q: %v", point, err)
		}
		if err == nil && out.String() != ins42ProbeMarker+"run-mount writable /run rw\n" {
			t.Errorf("unexpected run inventory with duplicate %q: %q", point, out.String())
		}
	}
}
