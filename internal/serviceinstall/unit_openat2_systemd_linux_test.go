//go:build linux

package serviceinstall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/installer"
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

const (
	systemdUnitsEnv  = "SHAPEBOX_TEST_SYSTEMD_UNITS"
	ins42ProbeEnv    = "SHAPEBOX_INS42_OPENAT2_PROBE"
	ins42ProbeWrite  = "SHAPEBOX_INS42_OPENAT2_WRITE_DIR"
	ins42ProbeMarker = "INS42-PROBE "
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

// TestINS42Openat2Probe is the probe the transient units run; it does
// nothing in an ordinary test run.
func TestINS42Openat2Probe(t *testing.T) {
	if os.Getenv(ins42ProbeEnv) != "1" {
		t.Skip("probe only, run by TestShippedUnitSandboxesAllowOpenat2")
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
	// The inventory-agent unit (installer): ReadWritePaths=DATA/node-agent.
	legacy, e := installer.NodeUnit(installer.ApplyPlan{Version: 2, Agent: installer.Artifact{Kind: "node-agent", SHA256: strings.Repeat("a", 64)}, Config: installer.Config{DataDir: data}})
	if e != nil {
		t.Fatal(e)
	}
	ins42Mkdir(t, data+"/node-agent", 0700, 0, 0)
	cases = append(cases, ins42Case{shippedUnit{"installer-node", string(legacy)}, data + "/node-agent", false})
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
			for _, d := range parseUnit(c.unit.text) {
				if d.section != "[Service]" || ins42NonSandboxKeys[d.key] {
					continue
				}
				// systemd refuses a unit whose User= or Group= does not
				// resolve (exit 217/216), numeric IDs included.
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
			args = append(args, probe, "-test.run=^TestINS42Openat2Probe$")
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
	in, e := os.Open(self)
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

// TestUnitBinaryOpenat2MatchesBinaries checks unitBinaryOpenat2 against the
// linked binaries: a binary listed false must link no openat2 symbol, and a
// binary listed true must. Opt-in with the systemd test (it builds three
// binaries).
func TestUnitBinaryOpenat2MatchesBinaries(t *testing.T) {
	requireDisposableSystemd(t)
	if _, e := exec.LookPath("go"); e != nil {
		t.Fatal("go toolchain required")
	}
	dir := t.TempDir()
	for binary, uses := range unitBinaryOpenat2 {
		out := filepath.Join(dir, binary)
		if b, e := exec.Command("go", "build", "-o", out, "../../cmd/"+binary).CombinedOutput(); e != nil {
			t.Fatalf("build %s: %v\n%s", binary, e, b)
		}
		b, e := exec.Command("go", "tool", "nm", out).Output()
		if e != nil {
			t.Fatal(e)
		}
		var symbols []string
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(strings.ToLower(line), "openat2") {
				symbols = append(symbols, strings.TrimSpace(line))
			}
		}
		if (len(symbols) > 0) != uses {
			t.Errorf("%s: unitBinaryOpenat2 says %v, linked openat2 symbols %q", binary, uses, symbols)
		}
		t.Logf("%s: openat2 symbols %q", binary, symbols)
	}
}
