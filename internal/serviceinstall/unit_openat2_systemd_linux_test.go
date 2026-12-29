//go:build linux

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// INS-42 regression with a real systemd: every unit this repository installs
// or ships is started as a transient service (systemd-run) with its exact
// [Service] sandbox properties, running an openat2 probe in place of its
// ExecStart. The probe makes the node agent's journal open, openat2 with
// RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS and O_NOFOLLOW,
// once read-only below "/" and once O_CREAT below the unit's writable state
// directory. The pre-INS-42 node unit is the control: it must reproduce the
// drill's ENOSYS, or the fixture cannot see the defect at all.
//
// Opt-in: it starts units, so it runs only as root in a disposable container
// with systemd as PID 1 (SHAPEBOX_TEST_SYSTEMD_UNITS=disposable-pid1), for
// example the lab host recipe: a --privileged --cgroupns=private golang
// container whose command installs systemd and execs /lib/systemd/systemd.
// The fixture must provide the accounts the units run as: UID/GID 61002 (as
// service-apply requires) and the packaged units' shapebox-cp.
//
// Build the test binary static (CGO_ENABLED=0 go test -c), as releases build
// node-agent: the probe runs at each node unit's ExecStart path, and with
// NoExecPaths=/ a dynamically linked probe cannot load its interpreter, so
// every node-unit case fails with 203/EXEC.

const (
	systemdUnitsEnv  = "SHAPEBOX_TEST_SYSTEMD_UNITS"
	ins42ProbeEnv    = "SHAPEBOX_INS42_OPENAT2_PROBE"
	ins42ProbeWrite  = "SHAPEBOX_INS42_OPENAT2_WRITE_DIR"
	ins42ProbeMarker = "INS42-PROBE "
	ins42FdpassAddr  = "SHAPEBOX_INS42_FDPASS_ADDR"
	ins42SelfPath    = "SHAPEBOX_INS42_SELF"
	ins45RunSocket   = "SHAPEBOX_INS45_RUN_SOCKET"
)

// ins42NonSandboxKeys are the [Service] keys not passed to systemd-run: the
// probe replaces ExecStart, runs once (so no restart, exit-status or start
// policy), is not a notify or long-running service, and needs none of the
// node's credentials. Every other key, including User=, Group=, paths and
// resource limits, is passed as the unit has it.
var ins42NonSandboxKeys = map[string]bool{
	"Type": true, "ExecStart": true, "Restart": true, "RestartSec": true, "SuccessExitStatus": true,
	"RestartPreventExitStatus": true, "TimeoutStopSec": true, "TimeoutStartSec": true, "RemainAfterExit": true,
	"NotifyAccess": true, "LoadCredential": true,
}

func requireDisposableSystemd(t *testing.T) {
	t.Helper()
	if os.Getenv(systemdUnitsEnv) != "disposable-pid1" {
		t.Skip(systemdUnitsEnv + "=disposable-pid1 required: starts transient units in a disposable systemd container")
	}
	comm, _ := os.ReadFile("/proc/1/comm")
	if strings.TrimSpace(string(comm)) != "systemd" || os.Geteuid() != 0 {
		t.Fatal(systemdUnitsEnv + " set, but not root with systemd as PID 1")
	}
}

// TestINS42Openat2Probe is the probe the transient units run (and the
// unprivileged receiver of TestNodeUnitsForbidExecOfWrittenFiles); it does
// nothing in an ordinary test run. Modes, by SHAPEBOX_INS42_OPENAT2_PROBE:
// "1" the openat2 probe, "send" and "recv" the descriptor-passing pair.
func TestINS42Openat2Probe(t *testing.T) {
	switch os.Getenv(ins42ProbeEnv) {
	case "1":
	case "send":
		ins42Send()
	case "recv":
		ins42Recv()
	case "mounts":
		ins42Mounts()
	case "run":
		ins45Run()
	case "selfwrite2":
		ins42SelfWrite("after-memfd", os.Getenv(ins42SelfPath))
		fmt.Printf("%smounts done\n", ins42ProbeMarker)
		os.Exit(0)
	default:
		t.Skip("probe only, run by the INS-42 systemd tests")
	}
	how := func(flags int, mode uint32) *unix.OpenHow {
		return &unix.OpenHow{Flags: uint64(flags | unix.O_NOFOLLOW | unix.O_CLOEXEC), Mode: uint64(mode), Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS}
	}
	report := func(op string, fd int, e error) {
		if e == nil {
			unix.Close(fd)
			fmt.Printf("%s%s ok\n", ins42ProbeMarker, op)
			return
		}
		name := unix.ErrnoName(e.(unix.Errno))
		fmt.Printf("%s%s %s\n", ins42ProbeMarker, op, name)
	}
	root, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		fmt.Printf("%sroot-open %v\n", ins42ProbeMarker, e)
		os.Exit(0)
	}
	fd, e := unix.Openat2(root, "etc", how(unix.O_RDONLY|unix.O_DIRECTORY, 0))
	report("read", fd, e)
	if dir := os.Getenv(ins42ProbeWrite); dir != "" {
		d, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			fmt.Printf("%sstate-open %v\n", ins42ProbeMarker, e)
			os.Exit(0)
		}
		// The agent's lock open: nodeclient.openJournalAt(state, "lock", O_RDWR|O_CREAT, 0600).
		fd, e = unix.Openat2(d, "lock", how(unix.O_RDWR|unix.O_CREAT, 0600))
		report("create", fd, e)
	}
	os.Exit(0) // no test framework output in the unit's stdout
}

// ins42Send runs inside a node unit's sandbox as the agent would: it writes a
// copy of /usr/bin/id into SHAPEBOX_INS42_OPENAT2_WRITE_DIR (or a memfd for
// "memfd"), makes it set-user-ID, reopens it read-only and passes that
// descriptor over the abstract unix socket SHAPEBOX_INS42_FDPASS_ADDR.
func ins42Send() {
	fail := func(step string, e error) {
		fmt.Printf("%ssend %s %v\n", ins42ProbeMarker, step, e)
		os.Exit(0)
	}
	content, e := os.ReadFile("/usr/bin/id")
	if e != nil {
		fail("read-id", e)
	}
	var f *os.File
	if dir := os.Getenv(ins42ProbeWrite); dir == "memfd" {
		fd, e := unix.MemfdCreate("ins42", 0)
		if e != nil {
			fail("memfd_create", e)
		}
		w := os.NewFile(uintptr(fd), "memfd")
		if _, e = w.Write(content); e != nil {
			fail("write", e)
		}
		if e = unix.Fchmod(fd, 0o4755); e != nil {
			fail("fchmod", e)
		}
		// A read-only reopen, so the receiver's exec is not ETXTBSY.
		if f, e = os.Open(fmt.Sprintf("/proc/self/fd/%d", fd)); e != nil {
			fail("reopen", e)
		}
		w.Close()
	} else {
		path := filepath.Join(dir, "ins42-suid")
		os.Remove(path)
		if e = os.WriteFile(path, content, 0o755); e != nil {
			fail("write", e)
		}
		if e = unix.Chmod(path, 0o4755); e != nil {
			fail("chmod", e)
		}
		if f, e = os.Open(path); e != nil {
			fail("open", e)
		}
	}
	c, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: "@" + os.Getenv(ins42FdpassAddr), Net: "unix"})
	if e != nil {
		fail("dial", e)
	}
	if _, _, e = c.WriteMsgUnix([]byte("x"), unix.UnixRights(int(f.Fd())), nil); e != nil {
		fail("sendmsg", e)
	}
	fmt.Printf("%ssend ok %s\n", ins42ProbeMarker, ins42Describe(f))
	os.Exit(0)
}

type unitProbeMount struct {
	parent, point, options, fsType string
	shared                         bool
}

type unitProbeMounts struct {
	order []string
	ids   map[string][]string
	byID  map[string]unitProbeMount
}

// mountinfo escapes ASCII spaces in paths. Other whitespace, including CR
// and Unicode line separators, is path data. Keep the kernel's escaping
// through the probe output so that ASCII space remains an unambiguous separator.
func parseUnitProbeMounts(raw []byte) (unitProbeMounts, error) {
	text, complete := strings.CutSuffix(string(raw), "\n")
	if !complete {
		return unitProbeMounts{}, errors.New("incomplete mountinfo")
	}
	mounts := unitProbeMounts{ids: make(map[string][]string), byID: make(map[string]unitProbeMount)}
	for line := range strings.SplitSeq(text, "\n") {
		left, right, ok := strings.Cut(line, " - ")
		fields, tail := strings.Split(left, " "), strings.SplitN(right, " ", 3)
		if !ok || len(fields) < 6 || len(tail) != 3 || slices.Contains(fields, "") || slices.Contains(tail, "") ||
			strings.ContainsAny(line, "\x00\t") || !strings.HasPrefix(fields[4], "/") {
			return unitProbeMounts{}, errors.New("malformed mountinfo")
		}
		id := fields[0]
		if _, exists := mounts.byID[id]; exists {
			return unitProbeMounts{}, errors.New("duplicate mount ID")
		}
		m := unitProbeMount{parent: fields[1], point: fields[4], options: fields[5], fsType: tail[0]}
		for _, opt := range fields[6:] {
			m.shared = m.shared || strings.HasPrefix(opt, "shared:")
		}
		if len(mounts.ids[m.point]) == 0 {
			mounts.order = append(mounts.order, m.point)
		}
		mounts.ids[m.point] = append(mounts.ids[m.point], id)
		mounts.byID[id] = m
	}
	return mounts, nil
}

// Follow the kernel's parent IDs, never the order of the mountinfo rows.
// A mount on an ancestor can hide a whole subtree. For example systemd can
// mount /proc/sys over a /proc that already has a binfmt_misc child, then
// mount a second binfmt_misc under the new /proc/sys.
func (mounts unitProbeMounts) topAt(point string) (unitProbeMount, error) {
	ids := mounts.ids[point]
	if len(ids) == 0 {
		return unitProbeMount{}, fmt.Errorf("missing mount at %q", point)
	}
	if len(ids) == 1 {
		return mounts.byID[ids[0]], nil
	}
	// Only inspect the requested path and its ancestors. Preserve the
	// original spelling of escaped paths, including non-ASCII whitespace.
	var chain []string
	for p := point; ; p = filepath.Dir(p) {
		if len(mounts.ids[p]) != 0 {
			chain = append(chain, p)
		}
		if p == "/" {
			break
		}
	}
	slices.Reverse(chain)
	visible := ""
	ancestors := make(map[string]bool)
	for _, p := range chain {
		children := make(map[string]string)
		var bases []string
		for _, id := range mounts.ids[p] {
			parent := mounts.byID[id].parent
			if children[parent] != "" {
				return unitProbeMount{}, fmt.Errorf("forked mount at %q", p)
			}
			children[parent] = id
			if mounts.byID[parent].point != p {
				bases = append(bases, parent)
			}
		}
		if visible == "" && len(bases) == 1 {
			// A root's parent may be outside the namespace.
			visible = bases[0]
		}
		// Each stack must be attached either to the visible parent or
		// to an ancestor that was demonstrably covered along this path.
		// Walk hidden stacks too so a disconnected cycle cannot disappear.
		top := ""
		count := 0
		for _, base := range bases {
			if base != visible && !ancestors[base] {
				return unitProbeMount{}, fmt.Errorf("unknown mount parent at %q", p)
			}
			for id := children[base]; id != ""; id = children[id] {
				count++
				if base == visible {
					top = id
					ancestors[id] = true
				}
			}
		}
		if top == "" || count != len(children) {
			return unitProbeMount{}, fmt.Errorf("ambiguous stacked mount at %q", p)
		}
		visible = top
	}
	return mounts.byID[visible], nil
}

func readUnitProbeMounts(path string) (unitProbeMounts, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return unitProbeMounts{}, err
	}
	return parseUnitProbeMounts(raw)
}

func failUnitProbeMounts(err error) {
	fmt.Fprintf(os.Stderr, "%smountinfo: %v\n", ins42ProbeMarker, err)
	os.Exit(1)
}

func selfProbeMounts() unitProbeMounts {
	mounts, err := readUnitProbeMounts("/proc/self/mountinfo")
	if err != nil {
		failUnitProbeMounts(err)
	}
	return mounts
}

func ins42WritableExec(w io.Writer, mounts unitProbeMounts) error {
	for _, point := range mounts.order {
		m, err := mounts.topAt(point)
		if err != nil {
			return err
		}
		// An autofs mount is only a trigger point. systemd 257 hosts show
		// the binfmt_misc automount point read-write here.
		if m.fsType == "autofs" {
			continue
		}
		opts := "," + m.options + ","
		if strings.Contains(opts, ",rw,") && !strings.Contains(opts, ",noexec,") {
			fmt.Fprintf(w, "%swritable-exec %s %s\n", ins42ProbeMarker, point, m.options)
		}
	}
	return nil
}

func ins42Mounts() {
	if err := ins42WritableExec(os.Stdout, selfProbeMounts()); err != nil {
		failUnitProbeMounts(err)
	}
	// The agent's own binary, installed root 0555 as in production: the
	// agent must not be able to make it writable or write it, also after
	// re-executing itself from a memfd (so the binary is no longer busy).
	self, _ := os.Readlink("/proc/self/exe")
	ins42SelfWrite("running", self)
	content, e := os.ReadFile(self)
	if e != nil {
		fmt.Printf("%sself-write after-memfd read %v\n", ins42ProbeMarker, e)
		fmt.Printf("%smounts done\n", ins42ProbeMarker)
		os.Exit(0)
	}
	mfd, e := unix.MemfdCreate("ins42-self", 0)
	if e == nil {
		_, e = unix.Write(mfd, content)
	}
	if e == nil {
		env := []string{ins42ProbeEnv + "=selfwrite2", ins42SelfPath + "=" + self}
		e = unix.Exec(fmt.Sprintf("/proc/self/fd/%d", mfd), []string{self, "-test.run=^TestINS42Openat2Probe$"}, env)
	}
	fmt.Printf("%sself-write after-memfd reexec %v\n", ins42ProbeMarker, e)
	fmt.Printf("%smounts done\n", ins42ProbeMarker)
	os.Exit(0)
}

// ins42SelfWrite tries to make path writable and to open it for writing, and
// prints both answers ("ok" or the errno).
func ins42SelfWrite(stage, path string) {
	answer := func(e error) string {
		if e == nil {
			return "ok"
		}
		return unix.ErrnoName(e.(unix.Errno))
	}
	chmod := unix.Chmod(path, 0o755)
	fd, open := unix.Open(path, unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if open == nil {
		unix.Close(fd)
	}
	fmt.Printf("%sself-write %s chmod=%s open=%s\n", ins42ProbeMarker, stage, answer(chmod), answer(open))
}

// ins42Describe is the descriptor's mode and its mount's options, from the
// sender's view: the test log records what the receiver was handed.
func ins42Describe(f *os.File) string {
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil {
		return "fstat-failed"
	}
	info, _ := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()))
	mnt := ""
	for _, l := range strings.Split(string(info), "\n") {
		if v, ok := strings.CutPrefix(l, "mnt_id:"); ok {
			mnt = strings.TrimSpace(v)
		}
	}
	opts := "?"
	if m, ok := selfProbeMounts().byID[mnt]; ok {
		opts = m.point + " " + m.options
	}
	return fmt.Sprintf("mode=%o uid=%d mount=%q", st.Mode&0o7777, st.Uid, opts)
}

// ins42Recv runs outside every unit as nobody: it receives one descriptor and
// executes it. The exec answer (an errno) or id's output is the result.
func ins42Recv() {
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: "@" + os.Getenv(ins42FdpassAddr), Net: "unix"})
	if e != nil {
		fmt.Printf("%srecv listen %v\n", ins42ProbeMarker, e)
		os.Exit(0)
	}
	fmt.Printf("%srecv listening\n", ins42ProbeMarker)
	c, e := l.AcceptUnix()
	if e != nil {
		os.Exit(0)
	}
	oob := make([]byte, 64)
	_, n, _, _, e := c.ReadMsgUnix(make([]byte, 8), oob)
	msgs, _ := unix.ParseSocketControlMessage(oob[:n])
	if e != nil || len(msgs) != 1 {
		fmt.Printf("%srecv no-fd %v\n", ins42ProbeMarker, e)
		os.Exit(0)
	}
	fds, e := unix.ParseUnixRights(&msgs[0])
	if e != nil || len(fds) != 1 {
		fmt.Printf("%srecv no-fd %v\n", ins42ProbeMarker, e)
		os.Exit(0)
	}
	e = unix.Exec(fmt.Sprintf("/proc/self/fd/%d", fds[0]), []string{"id"}, nil)
	fmt.Printf("%srecv exec %s\n", ins42ProbeMarker, unix.ErrnoName(e.(unix.Errno)))
	os.Exit(0)
}

type ins42Case struct {
	unit     shippedUnit
	writeDir string // the unit's writable state directory, as the unit sees it
	enosys   bool   // the expected answer: ENOSYS, or success
}

func TestShippedUnitSandboxesAllowOpenat2(t *testing.T) {
	requireDisposableSystemd(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	suffix := make([]byte, 4)
	rand.Read(suffix)
	tag := hex.EncodeToString(suffix)

	// The probe binary must be visible to a unit with PrivateTmp= and
	// ProtectSystem=strict: a 0755 copy of this test binary below /opt.
	probeDir := "/opt/shapebox-ins42-" + tag
	ins42Mkdir(t, probeDir, 0755, 0, 0)
	probe := filepath.Join(probeDir, "probe")
	copyExecutable(t, probe)

	// State directories outside /tmp (PrivateTmp hides it), created as the
	// installers create them, for units rendered on this data directory.
	data := "/var/lib/shapebox-ins42-" + tag
	ins42Mkdir(t, data, 0700, 0, 0)
	t.Cleanup(func() { os.RemoveAll(data); os.RemoveAll(probeDir) })

	var cases []ins42Case
	// Split-service units (serviceinstall), in each plan shape that changes them.
	split := func(p Plan) Plan { p.Config.Installer.DataDir = data; return sealFixture(p) }
	minimal := split(fixturePlan())
	envelope := envelopeFixture()
	envelope.Config.Installer.DataDir = data
	envelope = sealFixture(envelope)
	publication := split(publicationPlanFixture(t))
	optIn := optInFixture()
	optIn.Config.Installer.DataDir = data
	optIn = sealFixture(optIn)
	forwarding := m5DeliveryUnitPlan()
	forwarding.Config.Installer.DataDir = data
	forwarding.Forwarding = &ForwardingPlan{Unit: networkUnit(forwarding)}
	ins42Mkdir(t, data+"/service-agent", 0700, int(UID), int(GID))
	ins42Mkdir(t, "/var/lib/shapebox-node", 0700, 0, 0)
	t.Cleanup(func() { os.Remove("/var/lib/shapebox-node") })
	cases = append(cases,
		ins42Case{shippedUnit{"serviceinstall-node-minimal", minimal.NodeUnit}, "/var/lib/shapebox-node", false},
		ins42Case{shippedUnit{"serviceinstall-node-envelope", envelope.NodeUnit}, "/var/lib/shapebox-node", false},
		ins42Case{shippedUnit{"serviceinstall-node-publication", publication.NodeUnit}, "/var/lib/shapebox-node", false},
		// The control: the node unit as installers rendered it before INS-42.
		ins42Case{shippedUnit{"serviceinstall-node-pre-ins42", preINS42NodeUnit(t, minimal.NodeUnit)}, "/var/lib/shapebox-node", true},
		ins42Case{shippedUnit{"serviceinstall-helper", minimal.HelperUnit}, "", false},
		ins42Case{shippedUnit{"serviceinstall-helper-optin", optIn.HelperUnit}, "", false},
		ins42Case{shippedUnit{"serviceinstall-network", forwarding.Forwarding.Unit}, "", false},
	)
	// Packaged control-plane units: they keep RestrictSUIDSGID=yes because
	// their binaries make no openat2 call (unitBinaryOpenat2), so the probe
	// gets ENOSYS there; without the setting nothing else in them blocks it.
	for _, u := range shippedUnits(t) {
		if !strings.HasPrefix(u.name, "packaging-") {
			continue
		}
		restricted := false
		for _, d := range parseUnit(u.text) {
			restricted = restricted || d.key == "RestrictSUIDSGID" && unitBoolTrue(d.value)
		}
		write := ""
		if strings.Contains(u.text, "\nStateDirectory=shapebox-backup\n") {
			write = "/var/lib/shapebox-backup"
		}
		cases = append(cases, ins42Case{u, write, restricted})
		if restricted {
			u.name += "-without-restrictsuidsgid"
			u.text = strings.ReplaceAll(u.text, "\nRestrictSUIDSGID=yes\n", "\n")
			cases = append(cases, ins42Case{u, write, false})
		}
	}
	t.Cleanup(func() { os.RemoveAll("/var/lib/shapebox-backup") })
	// The probe runs at each unit's own ExecStart path: the node units allow
	// executing nothing else (NoExecPaths=/, ExecPaths=).
	for _, c := range cases {
		installAt(t, unitExecPath(t, c.unit), probe)
	}

	for i, c := range cases {
		t.Run(c.unit.name, func(t *testing.T) {
			binary := unitExecBinary(t, c.unit)
			if unitBinaryOpenat2[binary] && c.enosys && !strings.HasSuffix(c.unit.name, "-pre-ins42") {
				t.Fatalf("%s runs %s, which uses openat2, but its sandbox is expected to fail openat2", c.unit.name, binary)
			}
			args := []string{"--wait", "--pipe", "--quiet", "--collect", "--unit", fmt.Sprintf("shapebox-ins42-%s-%d", tag, i), "-p", "Type=exec",
				"-E", ins42ProbeEnv + "=1"}
			if c.writeDir != "" {
				args = append(args, "-E", ins42ProbeWrite+"="+c.writeDir)
			}
			args = append(args, unitSandboxProperties(t, c.unit)...)
			args = append(args, unitExecPath(t, c.unit), "-test.run=^TestINS42Openat2Probe$")
			cmd := exec.CommandContext(ctx, "systemd-run", args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("systemd-run %v: %v\n%s", args, err, out)
			}
			want := "ok"
			if c.enosys {
				want = "ENOSYS"
			}
			results := map[string]string{}
			for _, line := range strings.Split(string(out), "\n") {
				if rest, ok := strings.CutPrefix(line, ins42ProbeMarker); ok {
					op, answer, _ := strings.Cut(rest, " ")
					results[op] = answer
				}
			}
			ops := []string{"read"}
			if c.writeDir != "" {
				ops = append(ops, "create")
			}
			for _, op := range ops {
				if results[op] != want {
					t.Errorf("%s (%s): openat2 %s answered %q, want %q\n%s", c.unit.name, binary, op, results[op], want, out)
				}
			}
			if len(results) != len(ops) {
				t.Errorf("%s: unexpected probe results %v\n%s", c.unit.name, results, out)
			}
			t.Logf("%s (%s): %v", c.unit.name, binary, results)
		})
	}
}

// unitSandboxProperties is the unit's [Service] section as systemd-run
// properties, without ins42NonSandboxKeys.
func unitSandboxProperties(t *testing.T, u shippedUnit) []string {
	t.Helper()
	var args []string
	for _, d := range parseUnit(u.text) {
		if d.section != "[Service]" || ins42NonSandboxKeys[d.key] {
			continue
		}
		// systemd refuses a unit whose User= or Group= does not resolve
		// (exit 217/216), numeric IDs included.
		var missing error
		switch _, numeric := strconv.Atoi(d.value); {
		case d.key == "User" && numeric == nil:
			_, missing = user.LookupId(d.value)
		case d.key == "User":
			_, missing = user.Lookup(d.value)
		case d.key == "Group" && numeric == nil:
			_, missing = user.LookupGroupId(d.value)
		case d.key == "Group":
			_, missing = user.LookupGroup(d.value)
		}
		if missing != nil {
			t.Fatalf("the fixture lacks the %s %s the unit runs as (provision UID/GID 61002 and shapebox-cp): %v", d.key, d.value, missing)
		}
		args = append(args, "-p", d.key+"="+d.value)
	}
	return args
}

// unitExecPath is the absolute executable of the unit's ExecStart.
func unitExecPath(t *testing.T, u shippedUnit) string {
	t.Helper()
	for _, d := range parseUnit(u.text) {
		if d.section == "[Service]" && d.key == "ExecStart" {
			return strings.Fields(strings.TrimLeft(d.value, "-+!@:"))[0]
		}
	}
	t.Fatalf("%s has no ExecStart", u.name)
	return ""
}

// installAt copies from to path (root 0555, parents 0755) unless a previous call
// installed it already; it refuses to replace anything it did not create and
// removes what it created at cleanup.
func installAt(t *testing.T, path, from string) {
	t.Helper()
	if installed[path] {
		return
	}
	if _, e := os.Lstat(path); e == nil {
		t.Fatalf("%s exists: not a disposable fixture", path)
	}
	top := path
	for {
		parent := filepath.Dir(top)
		if _, e := os.Lstat(parent); e == nil {
			break
		}
		top = parent
	}
	if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
		t.Fatal(e)
	}
	copyFile(t, from, path)
	// As installed in production (installer apply.go, serviceinstall): root 0555.
	if e := os.Chmod(path, 0555); e != nil {
		t.Fatal(e)
	}
	installed[path] = true
	t.Cleanup(func() { delete(installed, path); os.RemoveAll(top) })
}

var installed = map[string]bool{}

func sameContent(t *testing.T, a, b string) bool {
	t.Helper()
	x, e := os.ReadFile(a)
	if e != nil {
		t.Fatal(e)
	}
	y, e := os.ReadFile(b)
	return e == nil && bytes.Equal(x, y)
}

func ins42Mkdir(t *testing.T, path string, mode os.FileMode, uid, gid int) {
	t.Helper()
	if e := os.Mkdir(path, mode); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(path, mode); e != nil {
		t.Fatal(e)
	}
	if e := os.Chown(path, uid, gid); e != nil {
		t.Fatal(e)
	}
}

func copyExecutable(t *testing.T, to string) {
	t.Helper()
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	copyFile(t, self, to)
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	in, e := os.Open(from)
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	out, e := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.Copy(out, in); e != nil {
		t.Fatal(e)
	}
	if e = out.Close(); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(to, 0755); e != nil {
		t.Fatal(e)
	}
}

// ins42NodeUnits renders the node-agent unit for data with the agent digest
// sha, with its writable state directory as the unit sees it. (The root
// inventory-agent unit was removed with its install path, INS-44.)
func ins42NodeUnits(t *testing.T, data, sha string) []ins42Case {
	t.Helper()
	p := fixturePlan()
	p.Config.Installer.DataDir = data
	p.Agent.SHA256 = sha
	p = sealFixture(p)
	return []ins42Case{
		{unit: shippedUnit{"serviceinstall-node", p.NodeUnit}, writeDir: "/var/lib/shapebox-node"},
	}
}

// ins42Dirs makes the state directories ins42NodeUnits names, as
// service-apply does: DATA root 0700, DATA/service-agent 61002 0700 bound at
// /var/lib/shapebox-node (root 0700).
func ins42Dirs(t *testing.T, tag string) string {
	t.Helper()
	data := "/var/lib/shapebox-ins42-" + tag
	ins42Mkdir(t, data, 0700, 0, 0)
	ins42Mkdir(t, data+"/service-agent", 0700, int(UID), int(GID))
	ins42Mkdir(t, "/var/lib/shapebox-node", 0700, 0, 0)
	t.Cleanup(func() { os.RemoveAll(data); os.Remove("/var/lib/shapebox-node") })
	return data
}

func ins42Tag() string {
	b := make([]byte, 4)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// withoutExecRestriction is the unit without its NoExecPaths= and ExecPaths=
// lines: the control that shows those lines are what block the exec.
func withoutExecRestriction(t *testing.T, u shippedUnit) shippedUnit {
	t.Helper()
	var kept []string
	removed := 0
	for _, line := range strings.Split(u.text, "\n") {
		if strings.HasPrefix(line, "NoExecPaths=") || strings.HasPrefix(line, "ExecPaths=") {
			removed++
			continue
		}
		kept = append(kept, line)
	}
	if removed != 2 {
		t.Fatalf("%s: want one NoExecPaths= and one ExecPaths= line, removed %d", u.name, removed)
	}
	return shippedUnit{u.name + "-without-noexec", strings.Join(kept, "\n")}
}

// withoutNoNewPrivileges also drops NoNewPrivileges=yes, which makes systemd
// mount every file system of the unit's namespace nosuid (unless SELinux is
// in use). Even then the passed file gives no euid: the kernel ignores set-ID
// bits of a file on a mount of another mount namespace (mnt_may_suid). The
// control records that, so NoExecPaths= is a third layer, not the only one.
func withoutNoNewPrivileges(t *testing.T, u shippedUnit) shippedUnit {
	t.Helper()
	if strings.Count(u.text, "\nNoNewPrivileges=yes\n") != 1 {
		t.Fatalf("%s: want one NoNewPrivileges=yes", u.name)
	}
	return shippedUnit{u.name + "-or-nnp", strings.Replace(u.text, "\nNoNewPrivileges=yes\n", "\n", 1)}
}

// INS-42 review: without RestrictSUIDSGID= the agent can make a set-user-ID
// file (root-owned under the inventory agent). DATA root 0700 stops another
// account from reaching it by path; this checks the other way out, an open
// descriptor passed to another process that executes /proc/self/fd/N. Under
// each node unit's exact sandbox the probe writes a set-user-ID copy of id in
// every place it can write (its state directory, its private /tmp and
// /var/tmp, /dev/shm, /dev, a memfd) and passes it to nobody outside the
// unit, who executes it.
//
//   - With the unit's NoExecPaths= the exec fails with EACCES in every
//     file-system place the agent can write (a memfd is not a mount, so it
//     can still run, as nobody).
//   - Without NoExecPaths= the exec runs (the setting is what refuses it),
//     but still as nobody: NoNewPrivileges= mounts the namespace nosuid, and
//     without that too the kernel ignores set-ID bits on another mount
//     namespace's mount.
//   - The same probe run as root outside any unit does give nobody euid 0,
//     so the fixture would see a gain.
//
// In no case may nobody gain the file owner's euid.
func TestNodeUnitsForbidExecOfWrittenFiles(t *testing.T) {
	requireDisposableSystemd(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	tag := ins42Tag()
	probeDir := "/opt/shapebox-ins42-" + tag
	ins42Mkdir(t, probeDir, 0755, 0, 0)
	t.Cleanup(func() { os.RemoveAll(probeDir) })
	probe := filepath.Join(probeDir, "probe")
	copyExecutable(t, probe)
	data := ins42Dirs(t, tag)
	var cases []ins42Case
	for _, c := range ins42NodeUnits(t, data, strings.Repeat("a", 64)) {
		open := withoutExecRestriction(t, c.unit)
		cases = append(cases, c, ins42Case{unit: open, writeDir: c.writeDir}, ins42Case{unit: withoutNoNewPrivileges(t, open), writeDir: c.writeDir})
	}
	// No read-write mount of a node unit's namespace may allow exec: the
	// listed NoExecPaths= must cover every writable place, whatever
	// ProtectSystem= and the API mounts leave writable on this host.
	for i, c := range cases {
		if strings.Contains(c.unit.name, "-without-noexec") {
			continue
		}
		installAt(t, unitExecPath(t, c.unit), probe)
		args := []string{"--wait", "--pipe", "--quiet", "--collect", "--unit", fmt.Sprintf("shapebox-ins42-%s-m%d", tag, i), "-p", "Type=exec", "-E", ins42ProbeEnv + "=mounts"}
		args = append(args, unitSandboxProperties(t, c.unit)...)
		args = append(args, unitExecPath(t, c.unit), "-test.run=^TestINS42Openat2Probe$")
		out, e := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput()
		if e != nil || !strings.Contains(string(out), ins42ProbeMarker+"mounts done") {
			t.Fatalf("%s: mounts probe: %v (203/EXEC here: build the test binary with CGO_ENABLED=0)\n%s", c.unit.name, e, out)
		}
		selfWrites := 0
		for _, l := range strings.Split(string(out), "\n") {
			if rest, ok := strings.CutPrefix(l, ins42ProbeMarker+"writable-exec "); ok {
				t.Errorf("%s: read-write mount without noexec: %s", c.unit.name, rest)
			}
			if rest, ok := strings.CutPrefix(l, ins42ProbeMarker+"self-write "); ok {
				t.Logf("%s: its own binary: %s", c.unit.name, rest)
				selfWrites++
				// BindReadOnlyPaths= on the binary: EROFS for the root agent
				// (it owns the file), EPERM/EACCES for UID 61002.
				f := strings.Fields(rest)
				if len(f) != 3 || !strings.HasPrefix(f[1], "chmod=E") || !(f[2] == "open=EROFS" || f[2] == "open=EACCES") {
					t.Errorf("%s: the agent could change or write its own binary: %s", c.unit.name, rest)
				}
			}
		}
		if selfWrites != 2 {
			t.Errorf("%s: want the self-write probe before and after its memfd re-exec, have %d results\n%s", c.unit.name, selfWrites, out)
		}
		if info, e := os.Stat(unitExecPath(t, c.unit)); e != nil || info.Mode().Perm() != 0555 || !sameContent(t, probe, unitExecPath(t, c.unit)) {
			t.Errorf("%s: its installed binary changed: %v %v", c.unit.name, info.Mode(), e)
		}
	}
	// The positive control: the same sender as root in this namespace.
	if r := ins42FdPass(ctx, t, probe, nil, data, "ins42-"+tag+"-host", ""); r != "euid=0" {
		t.Fatalf("host-namespace control: want nobody to gain euid 0 from a root set-user-ID file, have %q: the fixture cannot see a gain", r)
	}
	n := 0
	for _, c := range cases {
		installAt(t, unitExecPath(t, c.unit), probe)
		restricted := !strings.Contains(c.unit.name, "-without-noexec")
		nnp := !strings.HasSuffix(c.unit.name, "-or-nnp")
		for _, dir := range []string{c.writeDir, "/tmp", "/var/tmp", "/dev/shm", "/dev/hugepages", "/dev/mqueue", "/dev", "/run", "/run/lock", "memfd"} {
			n++
			name := c.unit.name + "/" + strings.ReplaceAll(strings.Trim(dir, "/"), "/", "_")
			t.Run(name, func(t *testing.T) {
				addr := fmt.Sprintf("ins42-%s-%d", tag, n)
				result := ins42FdPass(ctx, t, probe, &c.unit, dir, addr, fmt.Sprintf("shapebox-ins42-%s-x%d", tag, n))
				t.Logf("%s: %s", name, result)
				switch {
				case strings.HasPrefix(result, "euid="):
					t.Fatalf("%s: nobody executed the agent's set-user-ID file and gained %s", name, result)
				case restricted && dir != "memfd" && result != "exec EACCES" && !strings.HasPrefix(result, "send write"):
					t.Errorf("%s: want the exec refused with EACCES (noexec), or no way to write there, have %q", name, result)
				case !restricted && nnp && (dir == c.writeDir || dir == "/tmp" || dir == "/var/tmp") && result != "noeuid":
					t.Errorf("%s: the control without NoExecPaths= should let nobody execute the file, have %q: the fixture cannot see what the setting blocks", name, result)
				}
			})
		}
	}
}

// ins42FdPass starts the receiver as nobody, runs the sender in u's sandbox
// (or, for a nil u, directly as root in this namespace) and returns the
// receiver's result: "exec ERRNO", "euid=N" when id ran with another
// effective UID, "noeuid" when it ran without one, or the sender's failure
// ("send STEP ERROR").
func ins42FdPass(ctx context.Context, t *testing.T, probe string, u *shippedUnit, dir, addr, unitName string) string {
	t.Helper()
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	recv := exec.CommandContext(rctx, probe, "-test.run=^TestINS42Openat2Probe$")
	recv.Env = []string{ins42ProbeEnv + "=recv", ins42FdpassAddr + "=" + addr}
	recv.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
	out, e := recv.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = recv.Start(); e != nil {
		t.Fatal(e)
	}
	lines := make(chan string, 16)
	go func() {
		b, _ := io.ReadAll(out)
		for _, l := range strings.Split(string(b), "\n") {
			lines <- l
		}
		close(lines)
	}()
	// Wait until the receiver's abstract socket is listening.
	for i := 0; i < 100; i++ {
		if b, _ := os.ReadFile("/proc/net/unix"); strings.Contains(string(b), "@"+addr+"\n") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	var send *exec.Cmd
	if u == nil {
		send = exec.CommandContext(ctx, probe, "-test.run=^TestINS42Openat2Probe$")
		send.Env = []string{ins42ProbeEnv + "=send", ins42ProbeWrite + "=" + dir, ins42FdpassAddr + "=" + addr}
	} else {
		args := []string{"--wait", "--pipe", "--quiet", "--collect", "--unit", unitName, "-p", "Type=exec",
			"-E", ins42ProbeEnv + "=send", "-E", ins42ProbeWrite + "=" + dir, "-E", ins42FdpassAddr + "=" + addr}
		args = append(args, unitSandboxProperties(t, *u)...)
		args = append(args, unitExecPath(t, *u), "-test.run=^TestINS42Openat2Probe$")
		send = exec.CommandContext(ctx, "systemd-run", args...)
	}
	sent, e := send.CombinedOutput()
	if e != nil {
		t.Fatalf("%v: %v\n%s", send.Args, e, sent)
	}
	for _, l := range strings.Split(string(sent), "\n") {
		if strings.HasPrefix(l, ins42ProbeMarker+"send ok") {
			t.Log(strings.TrimPrefix(l, ins42ProbeMarker))
		}
	}
	if !strings.Contains(string(sent), ins42ProbeMarker+"send ok") {
		recv.Process.Kill()
		recv.Wait()
		for _, l := range strings.Split(string(sent), "\n") {
			if rest, ok := strings.CutPrefix(l, ins42ProbeMarker); ok {
				return rest
			}
		}
		return "send no-result " + string(sent)
	}
	recv.Wait()
	result := ""
	for l := range lines {
		if rest, ok := strings.CutPrefix(l, ins42ProbeMarker+"recv "); ok && rest != "listening" {
			result = rest
		}
		if strings.HasPrefix(l, "uid=") {
			result = "noeuid"
			for _, f := range strings.Fields(l) {
				if v, ok := strings.CutPrefix(f, "euid="); ok {
					result = "euid=" + strings.SplitN(v, "(", 2)[0]
				}
			}
		}
	}
	return result
}

// The agent's own ExecStart still runs under NoExecPaths=/ and ExecPaths=:
// the real node-agent, at the unit's ExecStart path with the unit's argv and
// sandbox, gets as far as its configuration (no credentials here), exits 1
// with its own error and never fails to execute (203/EXEC). The binary is
// SHAPEBOX_INS42_NODE_AGENT, or built from ../../cmd/node-agent.
func TestNodeUnitsRunTheAgentExecStart(t *testing.T) {
	requireDisposableSystemd(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	agent := os.Getenv("SHAPEBOX_INS42_NODE_AGENT")
	if agent == "" {
		agent = filepath.Join(t.TempDir(), "node-agent")
		build := exec.CommandContext(ctx, "go", "build", "-o", agent, "../../cmd/node-agent")
		build.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, e := build.CombinedOutput(); e != nil {
			t.Fatalf("build node-agent (or set SHAPEBOX_INS42_NODE_AGENT): %v\n%s", e, b)
		}
	}
	tag := ins42Tag()
	data := ins42Dirs(t, tag)
	for i, c := range ins42NodeUnits(t, data, strings.Repeat("e", 64)) {
		t.Run(c.unit.name, func(t *testing.T) {
			exe := unitExecPath(t, c.unit)
			installAt(t, exe, agent)
			var argv []string
			for _, d := range parseUnit(c.unit.text) {
				if d.section == "[Service]" && d.key == "ExecStart" {
					argv = strings.Fields(d.value)
				}
			}
			args := []string{"--wait", "--pipe", "--collect", "--unit", fmt.Sprintf("shapebox-ins42-%s-agent%d", tag, i), "-p", "Type=exec"}
			args = append(args, unitSandboxProperties(t, c.unit)...)
			args = append(args, argv...)
			out, e := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(e, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "node agent failed: invalid node configuration") {
				t.Fatalf("%s: want the agent itself to run and refuse the missing configuration (exit 1), have %v\n%s", c.unit.name, e, out)
			}
			t.Logf("%s: %s exited 1: %s", c.unit.name, exe, strings.TrimSpace(string(out)))
		})
	}
}

func TestINS42MountInfoWritableExec(t *testing.T) {
	for _, sep := range []string{"\u00a0", "\u2028", "\r", "\v", "\xff", "\\040"} {
		point := "/data" + sep + "files"
		raw := "1 0 0:1 / / ro - ext4 root ro\n" +
			"2 1 0:2 / /tmp rw - tmpfs tmpfs rw\n" +
			"3 2 0:3 / /tmp rw,noexec - tmpfs tmpfs rw\n" +
			"4 1 0:4 / /auto rw - autofs systemd rw\n" +
			"5 1 0:5 /bind" + sep + "root " + point + " rw,nosuid shared:9 - tmpfs tmpfs rw\n"
		mounts, err := parseUnitProbeMounts([]byte(raw))
		if err != nil {
			t.Fatalf("separator %q: %v", sep, err)
		}
		if m := mounts.byID["2"]; m.point != "/tmp" || m.options != "rw" {
			t.Errorf("hidden mount by ID: %+v", m)
		}
		var out strings.Builder
		if err := ins42WritableExec(&out, mounts); err != nil {
			t.Fatal(err)
		}
		if want := ins42ProbeMarker + "writable-exec " + point + " rw,nosuid\n"; out.String() != want {
			t.Errorf("got %q, want %q", out.String(), want)
		}
	}
}

func TestINS42MountInfoIncomplete(t *testing.T) {
	const row = "1 0 0:1 / / rw - ext4 root rw"
	for _, raw := range []string{"", row, row + "\n2 1 0:2 / /tmp rw\n", "1 0 0:1 /  / rw - ext4 root rw\n"} {
		if _, err := parseUnitProbeMounts([]byte(raw)); err == nil {
			t.Errorf("accepted incomplete inventory %q", raw)
		}
	}
}

func TestINS42MountInfoStack(t *testing.T) {
	const bottom = "1 0 0:1 / /tmp ro - ext4 root ro\n"
	const middle = "2 1 0:2 / /tmp rw,noexec - tmpfs tmpfs rw\n"
	const top = "3 2 0:3 / /tmp rw - tmpfs tmpfs rw\n"
	if _, err := parseUnitProbeMounts([]byte(bottom + bottom)); err == nil {
		t.Fatal("accepted duplicate mount ID")
	}
	mounts, err := parseUnitProbeMounts([]byte(top + bottom + middle))
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := ins42WritableExec(&out, mounts); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != ins42ProbeMarker+"writable-exec /tmp rw\n" {
		t.Fatalf("missed writable top mount: %q", got)
	}
	for name, raw := range map[string]string{
		"fork":         bottom + middle + "3 1 0:3 / /tmp ro - tmpfs tmpfs ro\n",
		"disconnected": top + bottom,
		"cycle":        middle + "1 2 0:1 / /tmp ro - ext4 root ro\n",
	} {
		mounts, err := parseUnitProbeMounts([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := ins42WritableExec(io.Discard, mounts); err == nil {
			t.Errorf("accepted ambiguous /tmp stack: %s", name)
		}
	}
}

// Ubuntu 24.04 with the shipped unit's protected /proc/sys. The two
// binfmt_misc entries belong to different mount trees at the same path.
func TestINS42MountInfoCoveredParent(t *testing.T) {
	const point = "/proc/sys/fs/binfmt_misc"
	const root = "399 84 253:1 / / ro,nosuid,noexec,relatime - ext4 root ro\n"
	const proc = "402 399 0:46 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n"
	const original = "403 402 0:34 / " + point + " rw - binfmt_misc misc rw\n"
	const cover = "433 402 0:46 /sys /proc/sys ro,nosuid,nodev,noexec,relatime - proc proc rw\n"
	const overlay = "434 433 0:34 / " + point + " ro,nosuid,nodev,noexec,relatime - binfmt_misc misc rw\n"
	const writable = "435 434 0:35 / " + point + " rw - tmpfs tmpfs rw\n"
	const hidden = "436 403 0:36 / " + point + " rw - tmpfs tmpfs rw\n"

	for _, tc := range []struct{ name, raw, want string }{
		{"protected", root + proc + original + cover + overlay, ""},
		{"reordered", overlay + hidden + original + cover + proc + root, ""},
		{"writable_top", writable + overlay + cover + root + proc + original, ins42ProbeMarker + "writable-exec " + point + " rw\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mounts, err := parseUnitProbeMounts([]byte(tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			if err := ins42WritableExec(&out, mounts); err != nil || out.String() != tc.want {
				t.Fatalf("writable mounts %q, want %q, error %v", out.String(), tc.want, err)
			}
			if m := mounts.byID["403"]; m.point != point || m.options != "rw" {
				t.Fatal("covered descriptor's mount was lost")
			}
		})
	}
	for name, extra := range map[string]string{
		"unrelated": "450 399 0:5 / /other ro - tmpfs tmpfs ro\n451 450 0:5 / " + point + " ro - tmpfs tmpfs ro\n",
		"orphan":    "450 777 0:5 / " + point + " ro - tmpfs tmpfs ro\n",
		"fork":      "450 433 0:5 / " + point + " ro - tmpfs tmpfs ro\n",
		"cycle":     "450 451 0:5 / " + point + " ro - tmpfs tmpfs ro\n451 450 0:5 / " + point + " ro - tmpfs tmpfs ro\n",
	} {
		t.Run(name, func(t *testing.T) {
			mounts, err := parseUnitProbeMounts([]byte(root + proc + original + cover + overlay + extra))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := mounts.topAt(point); err == nil {
				t.Fatal("accepted uncertain mount ancestry")
			}
		})
	}
}
