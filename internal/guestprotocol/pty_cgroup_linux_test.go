//go:build linux

package guestprotocol

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestpty"
	"golang.org/x/sys/unix"
)

// AGENTS_CLOUD_TEST_PTY_CGROUP names a writable cgroup v2 directory holding the
// test process, for containers whose own /sys/fs/cgroup is read-only. Without
// it, the PTY manager resolves its cgroup exactly as the guest agent does.
func TestMain(m *testing.M) {
	if dir := os.Getenv("AGENTS_CLOUD_TEST_PTY_CGROUP"); dir != "" {
		ptyTestCgroupPath = dir
		ptyCgroupOpen = func() (int, error) { return ptyTestOpenDir(dir) }
	}
	os.Exit(m.Run())
}

// ptyTestCgroupPath is the manager's cgroup directory as a path, for tests that
// inspect it directly. Empty means the agent's own resolution is in use.
var ptyTestCgroupPath string

func ptyTestOpenDir(dir string) (int, error) {
	return unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

var ptyCgroupProbe struct {
	once sync.Once
	err  error
}

// requirePTYCgroup skips when this environment cannot give a shell its own
// cgroup leaf: a read-only /sys/fs/cgroup, or a seccomp filter that refuses
// clone3 (Docker's default). The guest agent has neither restriction, and its
// open fails closed (TestPTYOpenFailsClosedWithoutCgroup) rather than skipping.
func requirePTYCgroup(t *testing.T) {
	t.Helper()
	ptyCgroupProbe.once.Do(func() {
		c, err := openPTYCgroups()
		if err != nil {
			ptyCgroupProbe.err = err
			return
		}
		defer unix.Close(c.fd)
		leaf, fd, err := c.create()
		if err != nil {
			ptyCgroupProbe.err = err
			return
		}
		cmd := exec.Command("/bin/true")
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
		ptyCgroupProbe.err = cmd.Run()
		unix.Close(fd)
		if err = c.drain(leaf, time.Now().Add(time.Second)); ptyCgroupProbe.err == nil {
			ptyCgroupProbe.err = err
		}
	})
	if ptyCgroupProbe.err != nil {
		t.Skipf("PTY sessions need a writable cgroup v2 leaf and clone3 (set AGENTS_CLOUD_TEST_PTY_CGROUP; Docker needs seccomp allowing clone3): %v", ptyCgroupProbe.err)
	}
}

func ptyTestCgroupDir(t *testing.T) string {
	t.Helper()
	if ptyTestCgroupPath != "" {
		return ptyTestCgroupPath
	}
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	rel, err := parseOwnCgroup(raw)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join("/sys/fs/cgroup", rel)
}

func ptyLeaves(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(ptyTestCgroupDir(t))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ptyCgroupPrefix) {
			out = append(out, e.Name())
		}
	}
	return out
}

func ptyProcessGone(pid int, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if os.IsNotExist(err) {
			return true
		}
		if err == nil {
			end := strings.LastIndex(string(raw), ") ")
			if end >= 0 && strings.HasPrefix(string(raw)[end+2:], "Z ") {
				return true
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func ptyReadPID(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid < 2 {
		t.Fatal("invalid child PID")
	}
	return pid
}

func TestParseOwnCgroupAcceptsOnlyCleanUnifiedMembership(t *testing.T) {
	good, err := parseOwnCgroup([]byte("12:cpu:/legacy\n0::/system.slice/guest-agent.service\n"))
	if err != nil || good != "/system.slice/guest-agent.service" {
		t.Fatalf("unified membership: %q %v", good, err)
	}
	for _, raw := range []string{"12:cpu:/legacy\n", "0::relative\n", "0::/a/../b\n", "0::/a//b\n", ""} {
		if _, err := parseOwnCgroup([]byte(raw)); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

// BRW-31: a descendant that leaves the shell's process group (job control) or
// its session (setsid, the usual daemonization) survived close before; the
// session's cgroup leaf now kills it, and the leaf is removed.
func TestPTYCloseKillsDescendantsThatEscapedProcessGroupAndSession(t *testing.T) {
	m := ptyTestManager(t)
	c := ptyTestOpen(t, m, ptySpec())
	dir := t.TempDir()
	group, session := filepath.Join(dir, "group.pid"), filepath.Join(dir, "session.pid")
	leaves := ptyLeaves(t)
	if len(leaves) != 1 {
		t.Fatalf("session leaves: %v", leaves)
	}
	procs, err := os.ReadFile(filepath.Join(ptyTestCgroupDir(t), leaves[0], "cgroup.procs"))
	if err != nil || len(strings.Fields(string(procs))) != 1 {
		t.Fatalf("shell was not cloned into its leaf: %q %v", procs, err)
	}
	c.input(t, "set -m; sleep 30 & printf '%s' \"$!\" > "+shellQuote(group)+"; set +m; printf 'GROUP-%s\\n' ready\n")
	c.until(t, "GROUP-ready")
	escapedGroup := ptyReadPID(t, group)
	pgid, err := syscall.Getpgid(escapedGroup)
	if err != nil {
		t.Fatal(err)
	}
	shellPGID, err := syscall.Getpgid(c.m.sessions[c.identity.SessionID].cmd.Process.Pid)
	if err != nil || pgid == shellPGID {
		t.Fatal("job-control child did not leave the shell process group")
	}
	var escapedSession int
	if setsid, err := exec.LookPath("setsid"); err == nil {
		c.input(t, shellQuote(setsid)+" -f sh -c 'echo $$ > "+session+"; exec sleep 30' </dev/null >/dev/null 2>&1; while [ ! -s "+shellQuote(session)+" ]; do sleep 0.01; done; printf 'SESSION-%s\\n' ready\n")
		c.until(t, "SESSION-ready")
		escapedSession = ptyReadPID(t, session)
		if sid, err := unix.Getsid(escapedSession); err != nil || sid != escapedSession {
			t.Fatal("setsid child did not start a new session")
		}
	} else {
		t.Log("setsid not installed; covering the process-group escape only")
	}
	if r := ptyChecked(t, m, c.request("close")); !r.Closed {
		t.Fatalf("close did not finish: %+v", r)
	}
	if !ptyProcessGone(escapedGroup, time.Second) {
		t.Fatal("child that left the process group survived close")
	}
	if escapedSession != 0 && !ptyProcessGone(escapedSession, time.Second) {
		t.Fatal("child that left the session survived close")
	}
	if left := ptyLeaves(t); len(left) != 0 {
		t.Fatalf("session cgroup leaf not removed: %v", left)
	}
	s := m.sessions[c.identity.SessionID]
	s.mu.Lock()
	bad := s.cleanupError
	s.mu.Unlock()
	if bad {
		t.Fatal("clean close reported a cleanup error")
	}
}

// A natural shell exit also kills a daemonized descendant and removes the leaf.
func TestPTYNaturalExitKillsEscapedDescendant(t *testing.T) {
	m := ptyTestManager(t)
	c := ptyTestOpen(t, m, ptySpec())
	pidfile := filepath.Join(t.TempDir(), "child.pid")
	c.input(t, "set -m; sleep 30 & printf '%s' \"$!\" > "+shellQuote(pidfile)+"; exit 0\n")
	s := m.sessions[c.identity.SessionID]
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("shell did not exit")
	}
	if !ptyProcessGone(ptyReadPID(t, pidfile), time.Second) {
		t.Fatal("escaped child survived natural exit")
	}
	if left := ptyLeaves(t); len(left) != 0 {
		t.Fatalf("session cgroup leaf not removed: %v", left)
	}
}

// Leaves from an earlier agent epoch are killed and removed at startup; other
// cgroups are untouched.
func TestPTYManagerSweepsLeavesFromEarlierEpoch(t *testing.T) {
	requirePTYCgroup(t)
	base := ptyTestCgroupDir(t)
	stale := filepath.Join(base, ptyCgroupPrefix+"stale")
	nested := filepath.Join(stale, "nested")
	other := filepath.Join(base, "unrelated-brw31")
	for _, d := range []string{stale, nested, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.Remove(nested); _ = os.Remove(stale); _ = os.Remove(other) })
	leaf, err := os.Open(nested)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(leaf.Fd())}
	err = cmd.Start()
	leaf.Close()
	if err != nil {
		t.Fatal(err)
	}
	waited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(waited) }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-waited })
	ptyTestManager(t)
	select {
	case <-waited:
	case <-time.After(2 * time.Second):
		t.Fatal("process in stale leaf survived manager start")
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale leaf not removed: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("unrelated cgroup touched: %v", err)
	}
}

// Without a usable cgroup v2 directory no shell is started.
func TestPTYOpenFailsClosedWithoutCgroup(t *testing.T) {
	saved := ptyCgroupOpen
	plain := t.TempDir() // not cgroup2
	ptyCgroupOpen = func() (int, error) { return ptyTestOpenDir(plain) }
	m, err := NewPTYManager(context.Background())
	ptyCgroupOpen = saved
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close(context.Background()) })
	q := guestpty.Request{Version: 1, Op: "open", Identity: guestpty.Identity{SessionID: strings.Repeat("a", 32), OpenID: strings.Repeat("b", 32), ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "lab", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: m.Epoch()}}
	spec := ptySpec()
	q.Open = &spec
	r := ptyChecked(t, m, q)
	if r.Status != "rejected" || r.ErrorCode != "io_failed" {
		t.Fatalf("open without cgroup: %+v", r)
	}
	if s := m.sessions[q.Identity.SessionID]; s == nil || s.cmd != nil {
		t.Fatal("shell started without a cgroup leaf")
	}
	if entries, err := os.ReadDir(plain); err != nil || len(entries) != 0 {
		t.Fatalf("non-cgroup directory used as a cgroup: %v %v", entries, err)
	}
}
