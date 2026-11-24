//go:build linux

package hostruntime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The allocation publishes its disks by linking anonymous O_TMPFILE inodes
// with linkat(fd, "", dir, name, AT_EMPTY_PATH). Without CAP_DAC_READ_SEARCH
// the kernel refuses that link with ENOENT, and the allocation must fail
// closed: no named disk, no ownership record.
//
// Since the 2024 upstream change "vfs: relax linkat() AT_EMPTY_PATH - aka
// flink() - requirements", the capability is needed only when the file was
// opened under credentials other than the caller's (an f_cred pointer
// comparison). A capset always installs new credentials, so a file opened
// before the drop still needs the capability on every kernel; a file opened
// after it needs the capability only on kernels without the relaxation.
//
// The child reports what happened; the parent decides. Probes, not kernel
// version strings, establish which rule the running kernel applies.
//
// The test process need not start with the capability (the lab-host
// container never holds it). Before anything else the child records
// whether the capability is effective and whether a link of a file opened
// under the starting credentials succeeds. On a kernel without the
// relaxation and without the capability, that link is refused, and so is
// the allocation's own first link (the attempt intent record, before
// attempt-durable), so "opened before drop" cannot construct its
// precondition and skips.
const (
	// The allocation opens both O_TMPFILE disks, then the capability is
	// dropped at linkDropBoundary, just before the first disk linkat.
	linkDropAfterOpen = "after-open"
	// The capability is dropped before the allocation opens anything, as
	// the original test did.
	linkDropBeforeOpen = "before-open"

	linkDropBoundary           = "attempt-durable"
	allocationLinkResultPrefix = "ALLOCATION_LINK_RESULT "
	flinkProbeLinked           = "linked"
	// The last allocation boundary before its first linkat(AT_EMPTY_PATH),
	// the attempt intent record: both disks are open and synced.
	linkIntentBoundary = "tmp-data-synced"
)

type allocationLinkResult struct {
	Mode string `json:"mode"`
	// InitialCapability: CAP_DAC_READ_SEARCH was in the thread's effective
	// set when the child started, before any probe or drop.
	InitialCapability bool `json:"initial_capability"`
	// InitialProbe is the result of linkat(AT_EMPTY_PATH) on a probe
	// O_TMPFILE opened and linked under the starting credentials, before
	// anything else: "linked", an errno name, or "tmpfile: <err>".
	InitialProbe string `json:"initial_probe"`
	// Probe is the result of linkat(AT_EMPTY_PATH) on a probe O_TMPFILE
	// without the capability: "linked", an errno name, or "tmpfile: <err>".
	// After-open: the probe file was opened before the drop. Before-open:
	// it was opened after the drop.
	Probe   string   `json:"probe"`
	Dropped bool     `json:"dropped"`
	Hooks   []string `json:"hooks"`
	Errno   string   `json:"errno"`
	Error   string   `json:"error"`
}

const linkCapabilityBit = uint32(1) << uint(unix.CAP_DAC_READ_SEARCH)

// linkCapabilityEffective reports whether CAP_DAC_READ_SEARCH is in the
// effective set of the calling (locked) OS thread.
func linkCapabilityEffective() (bool, error) {
	var header unix.CapUserHeader
	header.Version = unix.LINUX_CAPABILITY_VERSION_3
	var caps [2]unix.CapUserData
	if err := unix.Capget(&header, &caps[0]); err != nil {
		return false, err
	}
	return caps[0].Effective&linkCapabilityBit != 0, nil
}

// dropLinkCapability removes CAP_DAC_READ_SEARCH from the calling (locked)
// OS thread and verifies it is gone.
func dropLinkCapability() error {
	var header unix.CapUserHeader
	header.Version = unix.LINUX_CAPABILITY_VERSION_3
	var caps [2]unix.CapUserData
	if err := unix.Capget(&header, &caps[0]); err != nil {
		return err
	}
	bit := linkCapabilityBit
	caps[0].Effective &^= bit
	caps[0].Permitted &^= bit
	caps[0].Inheritable &^= bit
	if err := unix.Capset(&header, &caps[0]); err != nil {
		return err
	}
	// Capget pid=0 inspects this same locked OS thread used by allocation.
	var observed [2]unix.CapUserData
	if err := unix.Capget(&header, &observed[0]); err != nil {
		return err
	}
	if observed[0].Effective&bit != 0 || observed[0].Permitted&bit != 0 {
		return errors.New("link capability remains on allocation thread")
	}
	return nil
}

func openFlinkProbe(dir int) (int, error) {
	return unix.Openat(dir, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
}

// flinkProbe links fd into dir the way the allocation does and removes the
// name again when the kernel allows it.
func flinkProbe(dir, fd int) string {
	if err := unix.Linkat(fd, "", dir, "probe", unix.AT_EMPTY_PATH); err != nil {
		var errno unix.Errno
		if errors.As(err, &errno) {
			return unix.ErrnoName(errno)
		}
		return err.Error()
	}
	if err := unix.Unlinkat(dir, "probe", 0); err != nil {
		return "linked, unlink: " + err.Error()
	}
	return flinkProbeLinked
}

func runAllocationLinkCapabilityChild(t *testing.T, input allocationCrashInput) {
	// Capabilities are per thread: the drop, the probe and the allocation
	// all run on this thread. It is never unlocked, so it exits with the
	// goroutine and its reduced credentials are never reused.
	runtime.LockOSThread()
	out := allocationLinkResult{Mode: input.DropLinkCapability, Hooks: []string{}}
	emit := func() {
		raw, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(os.Stdout, allocationLinkResultPrefix+string(raw))
	}
	dir, err := unix.Open(input.ProbeDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dir)
	// Before anything else: the starting capability and link rule.
	if out.InitialCapability, err = linkCapabilityEffective(); err != nil {
		t.Fatal(err)
	}
	initial, err := openFlinkProbe(dir)
	if err != nil {
		out.InitialProbe = "tmpfile: " + err.Error()
		emit()
		return
	}
	out.InitialProbe = flinkProbe(dir, initial)
	unix.Close(initial)
	record := func(boundary string) error {
		out.Hooks = append(out.Hooks, boundary)
		return nil
	}
	hook := record
	switch input.DropLinkCapability {
	case linkDropBeforeOpen:
		if err = dropLinkCapability(); err != nil {
			t.Fatal(err)
		}
		out.Dropped = true
		fd, err := openFlinkProbe(dir)
		if err != nil {
			out.Probe = "tmpfile: " + err.Error()
			emit()
			return
		}
		out.Probe = flinkProbe(dir, fd)
		unix.Close(fd)
	case linkDropAfterOpen:
		// Opened under the credentials the allocation's own O_TMPFILE disks
		// are opened under, before the drop replaces them.
		pre, err := openFlinkProbe(dir)
		if err != nil {
			out.Probe = "tmpfile: " + err.Error()
			emit()
			return
		}
		defer unix.Close(pre)
		hook = func(boundary string) error {
			_ = record(boundary)
			if boundary != linkDropBoundary || out.Dropped {
				return nil
			}
			if err := dropLinkCapability(); err != nil {
				return fmt.Errorf("drop link capability: %w", err)
			}
			out.Dropped = true
			out.Probe = flinkProbe(dir, pre)
			return nil
		}
	default:
		t.Fatalf("unknown link capability mode %q", input.DropLinkCapability)
	}
	err = allocatePublicationPairWithHook(context.Background(), input.Profile, input.Spec, hook)
	if err != nil {
		out.Error = err.Error()
		var errno unix.Errno
		if errors.As(err, &errno) {
			out.Errno = unix.ErrnoName(errno)
		}
	}
	emit()
}

func runAllocationLinkCapability(t *testing.T, mode string) (*PersistentManager, PublicationRestoreSpec, allocationLinkResult) {
	t.Helper()
	_, m, s, _, _ := allocationCrashFixture(t)
	// The fixture root: same file system as the allocation jail.
	probeDir := filepath.Join(filepath.Dir(filepath.Dir(m.p.Workspace)), "flink-probe")
	if err := os.Mkdir(probeDir, 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(allocationCrashInput{Profile: m.p, Spec: s, DropLinkCapability: mode, ProbeDir: probeDir})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPublicationAllocationCrashChild$", "-test.v")
	child.Env = append(os.Environ(), allocationCrashChildEnv+"="+base64.RawURLEncoding.EncodeToString(raw))
	output, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("link capability child failed: %v\n%s", err, output)
	}
	var out allocationLinkResult
	found := false
	scanner := bufio.NewScanner(bytes.NewReader(output))
	for scanner.Scan() {
		if line, ok := strings.CutPrefix(scanner.Text(), allocationLinkResultPrefix); ok {
			if found {
				t.Fatalf("duplicate link capability result\n%s", output)
			}
			if err = json.Unmarshal([]byte(line), &out); err != nil {
				t.Fatal(err)
			}
			found = true
		}
	}
	if !found || out.Mode != mode {
		t.Fatalf("link capability result not observed\n%s", output)
	}
	t.Logf("link capability child: %+v", out)
	if entries, err := os.ReadDir(probeDir); err != nil || len(entries) != 0 {
		t.Fatal("flink probe left entries", entries, err)
	}
	return m, s, out
}

// assertAllocationLinkRefused checks that the allocation stopped on the
// linkat refusal (ENOENT, right after lastHook, before any disk was linked)
// and published nothing.
func assertAllocationLinkRefused(t *testing.T, m *PersistentManager, s PublicationRestoreSpec, out allocationLinkResult, lastHook string) {
	t.Helper()
	if err := allocationLinkRefusal(out, lastHook); err != nil {
		t.Fatal(err)
	}
	assertAllocationNamedAbsent(t, m.p, s)
	if _, err := os.Stat(filepath.Join(m.p.Workspace, "publication-import-disks.json")); !os.IsNotExist(err) {
		t.Fatal("unsupported capability published ownership", err)
	}
}

// allocationLinkRefusal is the part of assertAllocationLinkRefused that reads
// only the child's report.
func allocationLinkRefusal(out allocationLinkResult, lastHook string) error {
	if out.Error == "" {
		return fmt.Errorf("allocation linked without required capability %v", out.Hooks)
	}
	if out.Errno != "ENOENT" {
		return fmt.Errorf("allocation failed with %q (errno %q), want the linkat(AT_EMPTY_PATH) refusal ENOENT", out.Error, out.Errno)
	}
	for _, hook := range out.Hooks {
		if strings.HasSuffix(hook, "-linked") || (strings.HasSuffix(hook, "-durable") && hook != lastHook) {
			return fmt.Errorf("allocation passed %s before the refusal: %v", hook, out.Hooks)
		}
	}
	if len(out.Hooks) == 0 || out.Hooks[len(out.Hooks)-1] != lastHook {
		return fmt.Errorf("allocation refused after %v, want right after %s", out.Hooks, lastHook)
	}
	return nil
}

// The child's starting state, from its initial probes.
type linkStart int

const (
	// CAP_DAC_READ_SEARCH held: a link is allowed on every kernel.
	linkStartHeld linkStart = iota + 1
	// Not held, but a same-credential link is allowed: relaxed kernel.
	linkStartRelaxed
	// Not held, and even a same-credential link is refused: a kernel
	// without the relaxation.
	linkStartStrict
)

func classifyLinkStart(out allocationLinkResult) (linkStart, error) {
	switch {
	case out.InitialProbe == flinkProbeLinked && out.InitialCapability:
		return linkStartHeld, nil
	case out.InitialProbe == flinkProbeLinked:
		return linkStartRelaxed, nil
	case out.InitialProbe == "ENOENT" && !out.InitialCapability:
		return linkStartStrict, nil
	}
	return 0, fmt.Errorf("initial probe: CAP_DAC_READ_SEARCH effective=%t, linkat(AT_EMPTY_PATH) of an O_TMPFILE opened under the starting credentials gave %q; want %q, or ENOENT without the capability", out.InitialCapability, out.InitialProbe, flinkProbeLinked)
}

const strictWithoutCapabilitySkip = "kernel without the relaxed flink rule, and the test started without CAP_DAC_READ_SEARCH (initial probe: effective capability absent, linkat(AT_EMPTY_PATH) of an O_TMPFILE opened under the starting credentials gave ENOENT): the allocation's first link, the attempt intent record, is refused at " + linkIntentBoundary + " before the drop at " + linkDropBoundary + ", so disks opened before a drop cannot be constructed; that refusal was checked, and \"opened after drop\" covers it. Start the test with CAP_DAC_READ_SEARCH to run this subtest"

// openedBeforeDropExpectation decides, from the child's report alone, what
// "opened before drop" must check: the allocation's last boundary before
// the refusal (empty: nothing to check), a skip reason (empty: none), or a
// failure.
func openedBeforeDropExpectation(out allocationLinkResult) (lastHook, skip string, err error) {
	start, err := classifyLinkStart(out)
	if err != nil {
		return "", "", err
	}
	if start == linkStartStrict {
		// The intent record link must have refused before the hook that
		// drops the capability.
		if out.Dropped || out.Probe != "" {
			return "", "", fmt.Errorf("started without CAP_DAC_READ_SEARCH on a kernel without the relaxed flink rule, yet the allocation reached the drop at %s (hooks %v, probe %q)", linkDropBoundary, out.Hooks, out.Probe)
		}
		return linkIntentBoundary, strictWithoutCapabilitySkip, nil
	}
	if !out.Dropped {
		return "", "", fmt.Errorf("precondition not constructed: capability not dropped at %s (hooks %v, error %q)", linkDropBoundary, out.Hooks, out.Error)
	}
	if out.Probe != "ENOENT" {
		return "", "", fmt.Errorf("precondition not constructed: linkat(AT_EMPTY_PATH) of an O_TMPFILE opened before the drop gave %q, want ENOENT", out.Probe)
	}
	return linkDropBoundary, "", nil
}

const relaxedFlinkSkip = "kernel has the relaxed flink rule (probe: linkat(AT_EMPTY_PATH) of an O_TMPFILE opened after dropping CAP_DAC_READ_SEARCH succeeded): a same-credential link needs no capability; \"opened before drop\" covers the refusal"

// openedAfterDropExpectation is openedBeforeDropExpectation for "opened
// after drop".
func openedAfterDropExpectation(out allocationLinkResult) (lastHook, skip string, err error) {
	start, err := classifyLinkStart(out)
	if err != nil {
		return "", "", err
	}
	if !out.Dropped {
		return "", "", fmt.Errorf("capability not dropped before the allocation (probe %q)", out.Probe)
	}
	switch out.Probe {
	case flinkProbeLinked:
		if start == linkStartStrict {
			return "", "", fmt.Errorf("kernel rule changed: a same-credential link without CAP_DAC_READ_SEARCH was refused at start and allowed after the drop")
		}
		return "", relaxedFlinkSkip, nil
	case "ENOENT":
		if start == linkStartRelaxed {
			return "", "", fmt.Errorf("kernel rule changed: a same-credential link without CAP_DAC_READ_SEARCH was allowed at start and refused after the drop")
		}
		// The first link is the attempt intent record, after both disks
		// are synced.
		return linkIntentBoundary, "", nil
	}
	return "", "", fmt.Errorf("flink probe gave %q, want %q or ENOENT", out.Probe, flinkProbeLinked)
}

func checkAllocationLinkCapability(t *testing.T, mode string, expect func(allocationLinkResult) (string, string, error)) {
	t.Helper()
	m, s, out := runAllocationLinkCapability(t, mode)
	lastHook, skip, err := expect(out)
	if err != nil {
		t.Fatal(err)
	}
	if lastHook != "" {
		assertAllocationLinkRefused(t, m, s, out, lastHook)
	}
	if skip != "" {
		t.Skip(skip)
	}
}

func TestPublicationAllocationMissingLinkCapabilityFailsClosed(t *testing.T) {
	// Holds on every kernel once the allocation reaches attempt-durable:
	// the disks were opened before the credentials changed, so linking them
	// needs CAP_DAC_READ_SEARCH. On a kernel without the relaxation, a test
	// started without the capability never gets there and skips.
	t.Run("opened before drop", func(t *testing.T) {
		checkAllocationLinkCapability(t, linkDropAfterOpen, openedBeforeDropExpectation)
	})
	// The original premise: the allocation opens its files after the drop.
	// Only kernels without the relaxed flink rule refuse that link.
	t.Run("opened after drop", func(t *testing.T) {
		checkAllocationLinkCapability(t, linkDropBeforeOpen, openedAfterDropExpectation)
	})
}

// The decisions above, on synthetic child reports. This covers the outcomes
// that one kernel cannot produce, such as a kernel without the relaxed flink
// rule on the lab host's 7.0.
func TestPublicationAllocationLinkCapabilityExpectations(t *testing.T) {
	refusedAtIntent := []string{"tmp-root-synced", "tmp-data-synced"}
	refusedAtDrop := append(append([]string{}, refusedAtIntent...), linkDropBoundary)
	report := func(held bool, initial string, dropped bool, probe string, hooks []string) allocationLinkResult {
		return allocationLinkResult{InitialCapability: held, InitialProbe: initial, Dropped: dropped, Probe: probe, Hooks: hooks, Error: "no such file or directory", Errno: "ENOENT"}
	}
	type want struct {
		lastHook string
		skip     string
		fails    bool
	}
	for _, tc := range []struct {
		name   string
		expect func(allocationLinkResult) (string, string, error)
		out    allocationLinkResult
		want   want
	}{
		{"before/held", openedBeforeDropExpectation, report(true, flinkProbeLinked, true, "ENOENT", refusedAtDrop), want{lastHook: linkDropBoundary}},
		{"before/relaxed without capability (lab host)", openedBeforeDropExpectation, report(false, flinkProbeLinked, true, "ENOENT", refusedAtDrop), want{lastHook: linkDropBoundary}},
		{"before/strict without capability", openedBeforeDropExpectation, report(false, "ENOENT", false, "", refusedAtIntent), want{lastHook: linkIntentBoundary, skip: strictWithoutCapabilitySkip}},
		{"before/strict without capability reached the drop", openedBeforeDropExpectation, report(false, "ENOENT", true, "ENOENT", refusedAtDrop), want{fails: true}},
		{"before/strict without capability, probe without drop", openedBeforeDropExpectation, report(false, "ENOENT", false, "ENOENT", refusedAtIntent), want{fails: true}},
		{"before/held but refused", openedBeforeDropExpectation, report(true, "ENOENT", false, "", refusedAtIntent), want{fails: true}},
		{"before/initial other errno", openedBeforeDropExpectation, report(false, "EPERM", false, "", refusedAtIntent), want{fails: true}},
		{"before/initial tmpfile refused", openedBeforeDropExpectation, report(false, "tmpfile: operation not supported", false, "", nil), want{fails: true}},
		{"before/initial probe missing", openedBeforeDropExpectation, report(false, "", false, "", refusedAtIntent), want{fails: true}},
		{"before/relaxed not dropped", openedBeforeDropExpectation, report(false, flinkProbeLinked, false, "", refusedAtIntent), want{fails: true}},
		{"before/held not dropped", openedBeforeDropExpectation, report(true, flinkProbeLinked, false, "", refusedAtIntent), want{fails: true}},
		{"before/probe linked after drop", openedBeforeDropExpectation, report(false, flinkProbeLinked, true, flinkProbeLinked, refusedAtDrop), want{fails: true}},
		{"after/held, relaxed kernel", openedAfterDropExpectation, report(true, flinkProbeLinked, true, flinkProbeLinked, nil), want{skip: relaxedFlinkSkip}},
		{"after/relaxed without capability (lab host)", openedAfterDropExpectation, report(false, flinkProbeLinked, true, flinkProbeLinked, nil), want{skip: relaxedFlinkSkip}},
		{"after/held, strict kernel", openedAfterDropExpectation, report(true, flinkProbeLinked, true, "ENOENT", refusedAtIntent), want{lastHook: linkIntentBoundary}},
		{"after/strict without capability", openedAfterDropExpectation, report(false, "ENOENT", true, "ENOENT", refusedAtIntent), want{lastHook: linkIntentBoundary}},
		{"after/strict start, linked after drop", openedAfterDropExpectation, report(false, "ENOENT", true, flinkProbeLinked, nil), want{fails: true}},
		{"after/relaxed start, refused after drop", openedAfterDropExpectation, report(false, flinkProbeLinked, true, "ENOENT", refusedAtIntent), want{fails: true}},
		{"after/not dropped", openedAfterDropExpectation, report(false, flinkProbeLinked, false, flinkProbeLinked, nil), want{fails: true}},
		{"after/tmpfile refused after drop", openedAfterDropExpectation, report(false, flinkProbeLinked, true, "tmpfile: operation not supported", nil), want{fails: true}},
		{"after/initial held but refused", openedAfterDropExpectation, report(true, "ENOENT", true, "ENOENT", refusedAtIntent), want{fails: true}},
		{"after/initial probe missing", openedAfterDropExpectation, report(false, "", true, "ENOENT", refusedAtIntent), want{fails: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lastHook, skip, err := tc.expect(tc.out)
			if (err != nil) != tc.want.fails || lastHook != tc.want.lastHook || skip != tc.want.skip {
				t.Fatalf("got lastHook %q, skip %q, err %v; want %+v", lastHook, skip, err, tc.want)
			}
			if lastHook == "" {
				return
			}
			// The report the decision accepts must also pass the refusal check
			// at that boundary; one refused at the other boundary must not.
			if err = allocationLinkRefusal(tc.out, lastHook); err != nil {
				t.Fatalf("refusal check at %s: %v", lastHook, err)
			}
			other := append([]string{}, tc.out.Hooks...)
			if lastHook == linkIntentBoundary {
				other = append(other, linkDropBoundary)
			} else {
				other = other[:len(other)-1]
			}
			moved := tc.out
			moved.Hooks = other
			if allocationLinkRefusal(moved, lastHook) == nil {
				t.Fatalf("refusal check at %s accepted hooks %v", lastHook, other)
			}
		})
	}
	for _, tc := range []struct {
		name string
		out  allocationLinkResult
	}{
		{"linked", allocationLinkResult{Hooks: refusedAtIntent}},
		{"other errno", allocationLinkResult{Hooks: refusedAtIntent, Error: "operation not supported", Errno: "EOPNOTSUPP"}},
		{"errno lost", allocationLinkResult{Hooks: refusedAtIntent, Error: "no such file or directory"}},
		{"disk linked", allocationLinkResult{Hooks: append(append([]string{}, refusedAtIntent...), "root-linked"), Error: "x", Errno: "ENOENT"}},
		{"no hooks", allocationLinkResult{Error: "x", Errno: "ENOENT"}},
	} {
		if allocationLinkRefusal(tc.out, linkIntentBoundary) == nil {
			t.Errorf("refusal check accepted %s: %+v", tc.name, tc.out)
		}
	}
}

// linkCapabilityEffective must agree with the kernel's own report for the
// thread. CAP_DAC_READ_SEARCH is bit 2 (linux/capability.h).
func TestPublicationAllocationLinkCapabilityEffectiveProbe(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	held, err := linkCapabilityEffective()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		t.Fatal(err)
	}
	var capEff uint64
	found := false
	for _, line := range strings.Split(string(raw), "\n") {
		if value, ok := strings.CutPrefix(line, "CapEff:"); ok {
			if _, err = fmt.Sscanf(strings.TrimSpace(value), "%x", &capEff); err != nil {
				t.Fatal(err)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("no CapEff in /proc/thread-self/status")
	}
	if want := capEff&(1<<2) != 0; held != want {
		t.Fatalf("linkCapabilityEffective = %t, CapEff %#x says %t", held, capEff, want)
	}
	t.Logf("CapEff %#x, CAP_DAC_READ_SEARCH effective %t", capEff, held)
}
