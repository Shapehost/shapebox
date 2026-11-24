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
)

type allocationLinkResult struct {
	Mode string `json:"mode"`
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

// dropLinkCapability removes CAP_DAC_READ_SEARCH from the calling (locked)
// OS thread and verifies it is gone.
func dropLinkCapability() error {
	var header unix.CapUserHeader
	header.Version = unix.LINUX_CAPABILITY_VERSION_3
	var caps [2]unix.CapUserData
	if err := unix.Capget(&header, &caps[0]); err != nil {
		return err
	}
	bit := uint32(1) << uint(unix.CAP_DAC_READ_SEARCH)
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
	if out.Error == "" {
		t.Fatal("allocation linked without required capability", out.Hooks)
	}
	if out.Errno != "ENOENT" {
		t.Fatalf("allocation failed with %q (errno %q), want the linkat(AT_EMPTY_PATH) refusal ENOENT", out.Error, out.Errno)
	}
	for _, hook := range out.Hooks {
		if strings.HasSuffix(hook, "-linked") || (strings.HasSuffix(hook, "-durable") && hook != lastHook) {
			t.Fatalf("allocation passed %s before the refusal: %v", hook, out.Hooks)
		}
	}
	if len(out.Hooks) == 0 || out.Hooks[len(out.Hooks)-1] != lastHook {
		t.Fatalf("allocation refused after %v, want right after %s", out.Hooks, lastHook)
	}
	assertAllocationNamedAbsent(t, m.p, s)
	if _, err := os.Stat(filepath.Join(m.p.Workspace, "publication-import-disks.json")); !os.IsNotExist(err) {
		t.Fatal("unsupported capability published ownership", err)
	}
}

func TestPublicationAllocationMissingLinkCapabilityFailsClosed(t *testing.T) {
	// Holds on every kernel: the disks were opened before the credentials
	// changed, so linking them needs CAP_DAC_READ_SEARCH.
	t.Run("opened before drop", func(t *testing.T) {
		m, s, out := runAllocationLinkCapability(t, linkDropAfterOpen)
		if !out.Dropped {
			t.Fatalf("precondition not constructed: capability not dropped at %s (hooks %v, error %q)", linkDropBoundary, out.Hooks, out.Error)
		}
		if out.Probe != "ENOENT" {
			t.Fatalf("precondition not constructed: linkat(AT_EMPTY_PATH) of an O_TMPFILE opened before the drop gave %q, want ENOENT", out.Probe)
		}
		assertAllocationLinkRefused(t, m, s, out, linkDropBoundary)
	})
	// The original premise: the allocation opens its files after the drop.
	// Only kernels without the relaxed flink rule refuse that link.
	t.Run("opened after drop", func(t *testing.T) {
		m, s, out := runAllocationLinkCapability(t, linkDropBeforeOpen)
		switch out.Probe {
		case flinkProbeLinked:
			t.Skip("kernel has the relaxed flink rule (probe: linkat(AT_EMPTY_PATH) of an O_TMPFILE opened after dropping CAP_DAC_READ_SEARCH succeeded): a same-credential link needs no capability; \"opened before drop\" covers the refusal")
		case "ENOENT":
		default:
			t.Fatalf("flink probe gave %q, want %q or ENOENT", out.Probe, flinkProbeLinked)
		}
		// The first link is the attempt intent record, after both disks
		// are synced.
		assertAllocationLinkRefused(t, m, s, out, "tmp-data-synced")
	})
}
