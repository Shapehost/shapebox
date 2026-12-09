//go:build linux

package guestprotocol

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestpty"
	"golang.org/x/sys/unix"
)

// Scoped PTY tests run in one of two placements:
//   - AGENTS_CLOUD_TEST_PTY_SYSTEMD=1: the product placement (systemd-run
//     --scope in agents-cloud-pty.slice). Needs root under systemd as PID 1.
//   - AGENTS_CLOUD_TEST_PTY_CGROUP=/sys/fs/cgroup/<dir>: a writable, delegated
//     cgroup v2 directory; each test gets its own child of it and the shell is
//     cloned into its session cgroup (needs clone3, so not Docker's default
//     seccomp profile).
//
// Without either, the scope-specific tests skip with the reason, and the
// general PTY tests use an uncontained manager (the pre-BRW-31 behaviour).
var (
	ptyTestSystemd   = os.Getenv("AGENTS_CLOUD_TEST_PTY_SYSTEMD") == "1"
	ptyTestCloneBase = os.Getenv("AGENTS_CLOUD_TEST_PTY_CGROUP")
)

var ptyCloneProbe struct {
	once sync.Once
	err  error
}

// ptyTestScoped reports whether this host can run scoped sessions.
func ptyTestScoped() error {
	if ptyTestSystemd {
		return nil
	}
	ptyCloneProbe.once.Do(func() {
		if ptyTestCloneBase == "" {
			ptyCloneProbe.err = errors.New("neither AGENTS_CLOUD_TEST_PTY_SYSTEMD nor AGENTS_CLOUD_TEST_PTY_CGROUP is set")
			return
		}
		rel, err := ptyTestCloneRel(ptyTestCloneBase + "/probe-" + strconv.Itoa(os.Getpid()))
		if err != nil {
			ptyCloneProbe.err = err
			return
		}
		dir := filepath.Join(ptyCgroupMount, rel)
		if err = os.Mkdir(dir, 0o700); err != nil {
			ptyCloneProbe.err = err
			return
		}
		defer os.Remove(dir)
		c, err := openPTYCgroups(rel, ptyPlaceClone)
		if err != nil {
			ptyCloneProbe.err = err
			return
		}
		defer unix.Close(c.root)
		name, _ := ptyScopeName()
		fd, err := c.prepareClone(name)
		if err != nil {
			ptyCloneProbe.err = err
			return
		}
		cmd := exec.Command("/bin/true")
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
		ptyCloneProbe.err = cmd.Run()
		unix.Close(fd)
		if err = c.removeClone(name); ptyCloneProbe.err == nil {
			ptyCloneProbe.err = err
		}
	})
	return ptyCloneProbe.err
}

func ptyTestCloneRel(dir string) (string, error) {
	rel, ok := strings.CutPrefix(filepath.Clean(dir), ptyCgroupMount+"/")
	if !ok || cleanRel(rel) != rel {
		return "", errors.New("AGENTS_CLOUD_TEST_PTY_CGROUP must name a directory below " + ptyCgroupMount)
	}
	return rel, nil
}

func requirePTYCgroup(t *testing.T) {
	t.Helper()
	if err := ptyTestScoped(); err != nil {
		t.Skipf("scoped PTY sessions need AGENTS_CLOUD_TEST_PTY_SYSTEMD=1 (root, systemd as init) or AGENTS_CLOUD_TEST_PTY_CGROUP (writable delegated cgroup v2, clone3 allowed): %v", err)
	}
}

// ptyTestCgroups returns the placement under test. The clone placement gets a
// fresh parent per call, removed after everything registered later.
func ptyTestCgroups(t *testing.T) func() (*ptyCgroups, error) {
	t.Helper()
	requirePTYCgroup(t)
	if ptyTestSystemd {
		return productPTYCgroups
	}
	token, err := ptyToken()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := ptyTestCloneRel(ptyTestCloneBase + "/brw31-" + token[:12])
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(ptyCgroupMount, rel)
	if err = os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(dir); err != nil {
			t.Errorf("test cgroup parent not empty: %v", err)
		}
	})
	return func() (*ptyCgroups, error) { return openPTYCgroups(rel, ptyPlaceClone) }
}

// ptyTestManagerFactory makes scoped managers where the host allows it,
// otherwise uncontained ones, for tests of behaviour that does not depend on
// scopes. Call it on the test goroutine.
func ptyTestManagerFactory(t *testing.T) func(context.Context) (*PTYManager, error) {
	t.Helper()
	if ptyTestScoped() != nil {
		return NewUncontainedPTYManagerForTests
	}
	cgroups := ptyTestCgroups(t)
	return func(ctx context.Context) (*PTYManager, error) { return newPTYManager(ctx, cgroups) }
}

func ptyScopedManager(t *testing.T) *PTYManager {
	t.Helper()
	cgroups := ptyTestCgroups(t)
	m, err := newPTYManager(context.Background(), cgroups)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if m.cgroups == nil {
		t.Fatal("scoped manager has no cgroups")
	}
	return m
}

func ptyParentDir(m *PTYManager) string { return filepath.Join(ptyCgroupMount, m.cgroups.parent) }

// ptyScopes lists the session scopes in the manager's parent.
func ptyScopes(t *testing.T, m *PTYManager) []string {
	t.Helper()
	entries, err := os.ReadDir(ptyParentDir(m))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ptyScopePrefix) {
			out = append(out, e.Name())
		}
	}
	return out
}

// ptyScopesGone waits for systemd's collection (immediate for clone placement).
func ptyScopesGone(t *testing.T, m *PTYManager, names ...string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		left := map[string]bool{}
		for _, n := range ptyScopes(t, m) {
			left[n] = true
		}
		var still []string
		for _, n := range names {
			if left[n] {
				still = append(still, n)
			}
		}
		if len(still) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("session scope not removed: %v", still)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func ptyProcessGone(pid int, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for {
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
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func ptyAlive(pid int) bool { return !ptyProcessGone(pid, 0) }

func ptyReadPID(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		raw, err := os.ReadFile(path)
		if err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 1 {
				return pid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no child PID in %s: %v", path, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func ptyCgroupOf(t *testing.T, pid int) string {
	t.Helper()
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// ptyEscapes starts three descendants that leave the shell's process group or
// session: a job-control child (own group), a setsid child (own session) and a
// double-forked daemon (own session, parent gone, reparented). It returns their
// PIDs after checking each really escaped.
func ptyEscapes(t *testing.T, c *ptyTestClient, s *ptySession) []int {
	t.Helper()
	dir := t.TempDir()
	group, session, daemon := filepath.Join(dir, "group"), filepath.Join(dir, "session"), filepath.Join(dir, "daemon")
	c.input(t, "set -m; sleep 60 & printf '%s' \"$!\" > "+shellQuote(group)+"; set +m; printf 'GROUP-%s\\n' ready\n")
	c.until(t, "GROUP-ready")
	setsid, err := exec.LookPath("setsid")
	if err != nil {
		t.Skip("setsid (util-linux) is not installed")
	}
	c.input(t, shellQuote(setsid)+" -f sh -c 'echo $$ > "+session+"; exec sleep 60' </dev/null >/dev/null 2>&1; printf 'SESSION-%s\\n' ready\n")
	c.until(t, "SESSION-ready")
	// fork, setsid, fork again, and the middle process exits: the classic daemon.
	c.input(t, "( "+shellQuote(setsid)+" sh -c 'sleep 60 </dev/null >/dev/null 2>&1 & echo $! > "+daemon+"' & ) ; printf 'DAEMON-%s\\n' ready\n")
	c.until(t, "DAEMON-ready")
	pids := []int{ptyReadPID(t, group), ptyReadPID(t, session), ptyReadPID(t, daemon)}
	shell := s.cmd.Process.Pid
	shellPGID, _ := syscall.Getpgid(shell)
	shellSID, _ := unix.Getsid(shell)
	if pgid, err := syscall.Getpgid(pids[0]); err != nil || pgid == shellPGID {
		t.Fatal("job-control child did not leave the shell process group")
	}
	for _, pid := range pids[1:] {
		if sid, err := unix.Getsid(pid); err != nil || sid == shellSID {
			t.Fatal("setsid child did not leave the shell session")
		}
	}
	if ppid := ptyPPID(t, pids[2]); ppid == shell {
		t.Fatal("daemon was not reparented")
	}
	for _, pid := range pids {
		if got := ptyCgroupOf(t, pid); got != ptyCgroupOf(t, shell) {
			t.Fatalf("descendant %d is not in the session scope: %q", pid, got)
		}
	}
	return pids
}

func ptyPPID(t *testing.T, pid int) int {
	t.Helper()
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(raw)[strings.LastIndex(string(raw), ") ")+2:])
	ppid, _ := strconv.Atoi(fields[1])
	return ppid
}

func ptyCleanupError(m *PTYManager, c *ptyTestClient) bool {
	s := m.sessions[c.identity.SessionID]
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cleanupError
}

// BRW-31: descendants that leave the shell's process group or session survived
// close before; the session scope now kills them all, and the scope goes away.
func TestPTYCloseKillsDescendantsThatEscapedProcessGroupAndSession(t *testing.T) {
	m := ptyScopedManager(t)
	c := ptyTestOpen(t, m, ptySpec())
	s := m.sessions[c.identity.SessionID]
	scopes := ptyScopes(t, m)
	if len(scopes) != 1 || scopes[0] != s.scope.name {
		t.Fatalf("session scopes: %v", scopes)
	}
	want := "0::/" + m.cgroups.parent + "/" + s.scope.name + "\n"
	if got := ptyCgroupOf(t, s.cmd.Process.Pid); got != want {
		t.Fatalf("shell is not in its scope: %q", got)
	}
	pids := ptyEscapes(t, c, s)
	if r := ptyChecked(t, m, c.request("close")); !r.Closed || r.Status != "closed" {
		t.Fatalf("close did not finish: %+v", r)
	}
	for _, pid := range pids {
		if !ptyProcessGone(pid, time.Second) {
			t.Fatalf("escaped descendant %d survived close", pid)
		}
	}
	ptyScopesGone(t, m, scopes...)
	if ptyCleanupError(m, c) {
		t.Fatal("clean close reported a cleanup error")
	}
}

// A natural shell exit also kills escaped descendants.
func TestPTYNaturalExitKillsEscapedDescendants(t *testing.T) {
	m := ptyScopedManager(t)
	c := ptyTestOpen(t, m, ptySpec())
	s := m.sessions[c.identity.SessionID]
	scopes := ptyScopes(t, m)
	pids := ptyEscapes(t, c, s)
	c.input(t, "exit 0\n")
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("shell did not exit")
	}
	for _, pid := range pids {
		if !ptyProcessGone(pid, time.Second) {
			t.Fatalf("escaped descendant %d survived natural exit", pid)
		}
	}
	ptyScopesGone(t, m, scopes...)
	r := ptyChecked(t, m, c.request("inspect"))
	if r.Status != "exited" || r.ExitCode == nil || *r.ExitCode != 0 {
		t.Fatalf("natural exit: %+v", r)
	}
}

// Closing one session kills only its own scope: another session, its escaped
// daemon and the agent itself are untouched. Concurrent closes stay separate.
func TestPTYCloseLeavesOtherSessionsAndTheAgent(t *testing.T) {
	m := ptyScopedManager(t)
	own := ptyCgroupOf(t, os.Getpid())
	clients := []*ptyTestClient{ptyTestOpen(t, m, ptySpec()), ptyTestOpen(t, m, ptySpec()), ptyTestOpen(t, m, ptySpec())}
	escaped := make([][]int, len(clients))
	for i, c := range clients {
		escaped[i] = ptyEscapes(t, c, m.sessions[c.identity.SessionID])
	}
	keep := clients[2]
	var wg sync.WaitGroup
	for _, c := range clients[:2] {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := m.Handle(context.Background(), c.request("close")); !r.Closed {
				t.Errorf("close: %+v", r)
			}
		}()
	}
	wg.Wait()
	for _, pids := range escaped[:2] {
		for _, pid := range pids {
			if !ptyProcessGone(pid, time.Second) {
				t.Fatalf("escaped descendant %d survived close", pid)
			}
		}
	}
	for _, pid := range escaped[2] {
		if !ptyAlive(pid) {
			t.Fatalf("another session's descendant %d was killed", pid)
		}
	}
	keep.input(t, "printf 'STILL-%s\\n' here\n")
	keep.until(t, "STILL-here")
	if got := ptyCgroupOf(t, os.Getpid()); got != own {
		t.Fatalf("agent cgroup changed: %q -> %q", own, got)
	}
}

// The process group was already gone (natural exit of the leader), and the
// scope's kill still reaches the session-escaped daemon: the kill does not
// depend on the process-group signal.
func TestPTYScopeKillAloneReachesEscapedDaemon(t *testing.T) {
	m := ptyScopedManager(t)
	c := ptyTestOpen(t, m, ptySpec())
	s := m.sessions[c.identity.SessionID]
	pids := ptyEscapes(t, c, s)
	if err := s.scope.kill(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, pid := range append(pids, s.cmd.Process.Pid) {
		if !ptyProcessGone(pid, time.Second) {
			t.Fatalf("scope kill missed %d", pid)
		}
	}
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		t.Fatal("monitor did not finish after the scope was killed")
	}
}

// Without cgroup.kill (Linux before 5.14) the scope is frozen, every member is
// SIGKILLed through a pidfd, and the scope is thawed.
func TestPTYFreezeFallbackKillsEscapedDescendants(t *testing.T) {
	m := ptyScopedManager(t)
	c := ptyTestOpen(t, m, ptySpec())
	s := m.sessions[c.identity.SessionID]
	scopes := ptyScopes(t, m)
	pids := ptyEscapes(t, c, s)
	saved := ptyCgroupKillFile
	ptyCgroupKillFile = "cgroup.kill-absent"
	t.Cleanup(func() { ptyCgroupKillFile = saved })
	// A child cgroup with its own member: the fallback walks the subtree.
	child := filepath.Join(ptyParentDir(m), s.scope.name, "nested")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	nested := exec.Command("sleep", "60")
	f, err := os.Open(child)
	if err != nil {
		t.Fatal(err)
	}
	nested.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(f.Fd())}
	err = nested.Start()
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	waited := make(chan struct{})
	go func() { _ = nested.Wait(); close(waited) }()
	t.Cleanup(func() { _ = nested.Process.Kill(); <-waited })
	if r := ptyChecked(t, m, c.request("close")); !r.Closed || r.Status != "closed" {
		t.Fatalf("close did not finish: %+v", r)
	}
	for _, pid := range pids {
		if !ptyProcessGone(pid, time.Second) {
			t.Fatalf("escaped descendant %d survived the freeze fallback", pid)
		}
	}
	select {
	case <-waited:
	case <-time.After(time.Second):
		t.Fatal("member of a child cgroup survived the freeze fallback")
	}
	if ptyTestSystemd {
		_ = os.Remove(child) // systemd cannot collect a scope with a foreign child
	}
	ptyScopesGone(t, m, scopes...)
	if ptyCleanupError(m, c) {
		t.Fatal("freeze fallback reported a cleanup error")
	}
}

// startStaleScope leaves what a dead agent leaves: a session scope holding a
// process that left its parent's session.
func startStaleScope(t *testing.T, c *ptyCgroups, name string) *exec.Cmd {
	t.Helper()
	var cmd *exec.Cmd
	if c.place == ptyPlaceSystemd {
		argv := systemdRunArgs(name, "sleep", "60")
		cmd = exec.Command(argv[0], argv[1:]...)
	} else {
		fd, err := c.prepareClone(name)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		cmd = exec.Command("sleep", "60")
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
	}
	cmd.SysProcAttr = ptySetsid(cmd.SysProcAttr)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(waited) }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-waited })
	deadline := time.Now().Add(3 * time.Second)
	for !strings.HasSuffix(strings.TrimSpace(ptyCgroupOf(t, cmd.Process.Pid)), "/"+name) {
		if time.Now().After(deadline) {
			t.Fatal("stale scope process not placed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cmd
}

func ptySetsid(a *syscall.SysProcAttr) *syscall.SysProcAttr {
	if a == nil {
		a = &syscall.SysProcAttr{}
	}
	a.Setsid = true
	return a
}

// After an agent restart, scopes left by the earlier agent are killed (never
// adopted); cgroups that are not exactly session scopes are left alone.
func TestPTYManagerSweepsScopesOfEarlierAgent(t *testing.T) {
	cgroups := ptyTestCgroups(t)
	earlier, err := cgroups()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(earlier.root)
	// What an earlier agent that died leaves: a scope it never closed, holding
	// a process that left the agent's session.
	stale, _ := ptyScopeName()
	staleCmd := startStaleScope(t, earlier, stale)
	parent := filepath.Join(ptyCgroupMount, earlier.parent)
	unrelated := []string{"agents-cloud-pty-notours.scope", "agents-cloud-pty-" + strings.Repeat("A", 32) + ".scope", "unrelated-brw31"}
	if ptyTestSystemd {
		unrelated = unrelated[:0] // the slice is systemd's; only check the agent leaves other units alone
	}
	for _, name := range unrelated {
		if err := os.Mkdir(filepath.Join(parent, name), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(filepath.Join(parent, name)) })
	}
	other := exec.Command("sleep", "60")
	other.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	otherDone := make(chan struct{})
	go func() { _ = other.Wait(); close(otherDone) }()
	t.Cleanup(func() { _ = other.Process.Kill(); <-otherDone })

	restarted, err := newPTYManager(context.Background(), cgroups)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close(context.Background()) })
	if !ptyProcessGone(staleCmd.Process.Pid, 2*time.Second) {
		t.Fatal("process in an earlier agent's scope survived restart")
	}
	ptyScopesGone(t, restarted, stale)
	for _, name := range unrelated {
		if _, err := os.Stat(filepath.Join(parent, name)); err != nil {
			t.Fatalf("unrelated cgroup %s touched: %v", name, err)
		}
	}
	if !ptyAlive(other.Process.Pid) {
		t.Fatal("process outside the session scopes was killed")
	}
	// The restarted manager still serves scoped sessions.
	c := ptyTestOpen(t, restarted, ptySpec())
	if s := restarted.sessions[c.identity.SessionID]; s.scope == nil || s.scope.name == stale {
		t.Fatal("restarted manager did not give the session a fresh scope")
	}
}

func ptyOpenRequest(m *PTYManager) guestpty.Request {
	q := guestpty.Request{Version: 1, Op: "open", Identity: guestpty.Identity{SessionID: strings.Repeat("a", 32), OpenID: strings.Repeat("b", 32), ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "lab", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: m.Epoch()}}
	spec := ptySpec()
	q.Open = &spec
	return q
}

// Without a scope there is no shell: no cgroup v2 mount, no systemd-run, a
// systemd-run that fails, or one that runs the shell without placing it.
func TestPTYOpenFailsClosedWithoutScope(t *testing.T) {
	dir, plain := t.TempDir(), t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	leader := filepath.Join(dir, "leader")
	cases := []struct {
		name, run, mount string
		unplaced         bool
	}{
		{name: "no cgroup2 mount", run: "/bin/true", mount: plain},
		{name: "no systemd-run", run: filepath.Join(dir, "missing"), mount: "/sys/fs/cgroup"},
		{name: "systemd-run fails", run: write("fail", "exit 1\n"), mount: "/sys/fs/cgroup"},
		// Execs a process without placing it: the open fails after the bounded
		// wait, and the session's process is killed.
		{name: "shell not placed", run: write("unplaced", "echo $$ > "+shellQuote(leader)+"\nexec sleep 60\n"), mount: "/sys/fs/cgroup", unplaced: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mount != plain && !isCgroup2Path(tc.mount) {
				t.Skip("no cgroup v2 at /sys/fs/cgroup")
			}
			savedRun, savedMount := ptySystemdRun, ptyCgroupMount
			ptySystemdRun, ptyCgroupMount = tc.run, tc.mount
			t.Cleanup(func() { ptySystemdRun, ptyCgroupMount = savedRun, savedMount })
			m, err := newPTYManager(context.Background(), productPTYCgroups)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.Close(context.Background()) })
			q := ptyOpenRequest(m)
			start := time.Now()
			r := ptyChecked(t, m, q)
			if r.Status != "rejected" || r.ErrorCode != "io_failed" || r.WriterLease != "" {
				t.Fatalf("open without a scope: %+v", r)
			}
			s := m.sessions[q.Identity.SessionID]
			if s == nil || s.cmd != nil || s.scope != nil || !s.cleanupError {
				t.Fatal("a session started without a scope")
			}
			if tc.unplaced {
				if took := time.Since(start); took < ptyPlaceTimeout || took > ptyPlaceTimeout+2*time.Second {
					t.Fatalf("placement wait not bounded by %v: %v", ptyPlaceTimeout, took)
				}
				if !ptyProcessGone(ptyReadPID(t, leader), time.Second) {
					t.Fatal("unplaced session process survived the failed open")
				}
			}
			if entries, _ := os.ReadDir(plain); len(entries) != 0 {
				t.Fatalf("non-cgroup directory used as a cgroup: %v", entries)
			}
		})
	}
}

func isCgroup2Path(p string) bool {
	var fs unix.Statfs_t
	return unix.Statfs(p, &fs) == nil && fs.Type == unix.CGROUP2_SUPER_MAGIC
}

// The unit and slice names come from agent constants and 128 random bits only.
func TestPTYScopeNamesAndSystemdRunArgv(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		name, err := ptyScopeName()
		if err != nil || !isPTYScopeName(name) || seen[name] {
			t.Fatalf("scope name %q %v", name, err)
		}
		seen[name] = true
	}
	for _, bad := range []string{"", "agents-cloud-pty-.scope", "agents-cloud-pty-" + strings.Repeat("a", 31) + ".scope", "agents-cloud-pty-" + strings.Repeat("a", 33) + ".scope",
		"agents-cloud-pty-" + strings.Repeat("A", 32) + ".scope", "agents-cloud-pty-" + strings.Repeat("a", 32) + ".service", "x-agents-cloud-pty-" + strings.Repeat("a", 32) + ".scope",
		"agents-cloud-pty-" + strings.Repeat("a", 31) + "/.scope", "agents-cloud-pty-" + strings.Repeat("g", 32) + ".scope"} {
		if isPTYScopeName(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
	name := "agents-cloud-pty-" + strings.Repeat("0", 32) + ".scope"
	want := []string{"/usr/bin/systemd-run", "--scope", "--quiet", "--no-ask-password", "--collect", "--slice=agents-cloud-pty.slice", "--unit=" + name, "--", "/bin/sh", "-i"}
	if got := systemdRunArgs(name, "/bin/sh", "-i"); !reflect.DeepEqual(got, want) {
		t.Fatalf("argv %q", got)
	}
	if ptySliceDir != "agents.slice/agents-cloud.slice/"+ptySlice {
		t.Fatal("slice directory does not match systemd's nesting of", ptySlice)
	}
	for _, bad := range []string{"", "/abs", "a/../b", "a//b", "./a", "a/"} {
		if _, err := openPTYCgroups(bad, ptyPlaceClone); err == nil {
			t.Errorf("accepted parent %q", bad)
		}
	}
}

// Only tests may build an uncontained manager. Every non-test Go file in the
// repository is checked (not only internal/ and cmd/), and inside the package
// newPTYManager may only be called by the two constructors, with the product
// placement for NewPTYManager and nil only for the test constructor.
func TestUncontainedPTYManagerHasNoProductCaller(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	var callers []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		// Like the go tool, ignore files whose names start with "." or "_".
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "_") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(src), "NewUncontainedPTYManagerForTests") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == "NewUncontainedPTYManagerForTests" {
				callers = append(callers, path)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(root, "internal", "guestprotocol", "pty_linux.go")
	if len(callers) != 1 || callers[0] != want {
		t.Fatalf("NewUncontainedPTYManagerForTests outside its definition: %v", callers)
	}
	// Inside the package: who calls newPTYManager, and with which placement.
	pkg, err := filepath.Glob(filepath.Join(root, "internal", "guestprotocol", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, path := range pkg {
		if name := filepath.Base(path); strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		uses := 0
		ast.Inspect(file, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == "newPTYManager" {
				uses++
			}
			return true
		})
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if fn.Name.Name == "newPTYManager" {
				uses--
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "newPTYManager" && len(call.Args) == 2 {
					arg := "?"
					if a, ok := call.Args[1].(*ast.Ident); ok {
						arg = a.Name
					}
					got[fn.Name.Name] = append(got[fn.Name.Name], arg)
					uses--
				}
				return true
			})
		}
		if uses != 0 {
			t.Fatalf("%s refers to newPTYManager other than by a direct call", path)
		}
	}
	if !reflect.DeepEqual(got, map[string][]string{"NewPTYManager": {"productPTYCgroups"}, "NewUncontainedPTYManagerForTests": {"nil"}}) {
		t.Fatalf("newPTYManager callers and placements: %v", got)
	}
	// The product placement is the systemd scope in the fixed slice.
	product, err := os.ReadFile(filepath.Join(root, "internal", "guestprotocol", "pty_cgroup_linux.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(product), "func productPTYCgroups() (*ptyCgroups, error) { return openPTYCgroups(ptySliceDir, ptyPlaceSystemd) }") {
		t.Fatal("productPTYCgroups no longer opens the systemd scope placement")
	}
}

// A real agent crash: a separate process (this test binary as the agent) opens
// a session, its shell starts escaped descendants, and the agent is SIGKILLed.
// The escapes outlive it (the BRW-31 gap); the next agent's start kills them.
func TestPTYRestartAfterAgentCrashKillsOrphanedScope(t *testing.T) {
	cgroups := ptyTestCgroups(t)
	c, err := cgroups()
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(c.root)
	pidfile := filepath.Join(t.TempDir(), "pids")
	agent := exec.Command(os.Args[0], "-test.run=^TestPTYCrashingAgentHelper$", "-test.count=1")
	agent.Env = append(os.Environ(), "BRW31_CRASH_PARENT="+c.parent, "BRW31_CRASH_PLACE="+strconv.Itoa(int(c.place)), "BRW31_CRASH_PIDS="+pidfile)
	agent.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err = agent.Start(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan struct{})
	go func() { _ = agent.Wait(); close(waited) }()
	t.Cleanup(func() { _ = agent.Process.Kill(); <-waited })
	var pids []int
	deadline := time.Now().Add(20 * time.Second)
	for len(pids) == 0 {
		if raw, err := os.ReadFile(pidfile); err == nil && strings.HasSuffix(string(raw), "\n") {
			for _, f := range strings.Fields(string(raw)) {
				pid, _ := strconv.Atoi(f)
				pids = append(pids, pid)
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("crashing agent did not report its session")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(pids) != 3 {
		t.Fatalf("crashing agent reported %v", pids)
	}
	_ = agent.Process.Signal(unix.SIGKILL)
	<-waited
	time.Sleep(200 * time.Millisecond)
	for _, pid := range pids {
		if !ptyAlive(pid) {
			t.Fatalf("escaped descendant %d died with the agent; the test proves nothing", pid)
		}
	}
	restarted, err := newPTYManager(context.Background(), cgroups)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close(context.Background()) })
	for _, pid := range pids {
		if !ptyProcessGone(pid, 2*time.Second) {
			t.Fatalf("orphaned descendant %d survived the restart sweep", pid)
		}
	}
	deadline = time.Now().Add(3 * time.Second)
	for len(ptyScopes(t, restarted)) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("orphaned scope left: %v", ptyScopes(t, restarted))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestPTYCrashingAgentHelper is the crashing agent of the test above; it skips
// unless that test started it.
func TestPTYCrashingAgentHelper(t *testing.T) {
	parent := os.Getenv("BRW31_CRASH_PARENT")
	if parent == "" {
		t.Skip("helper process for TestPTYRestartAfterAgentCrashKillsOrphanedScope")
	}
	place, _ := strconv.Atoi(os.Getenv("BRW31_CRASH_PLACE"))
	m, err := newPTYManager(context.Background(), func() (*ptyCgroups, error) { return openPTYCgroups(parent, ptyPlacement(place)) })
	if err != nil {
		t.Fatal(err)
	}
	c := ptyTestOpen(t, m, ptySpec())
	pids := ptyEscapes(t, c, m.sessions[c.identity.SessionID])
	out := ""
	for _, pid := range pids {
		out += strconv.Itoa(pid) + " "
	}
	if err = os.WriteFile(os.Getenv("BRW31_CRASH_PIDS"), []byte(out+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {} // until SIGKILL
}

// Drain never claims a live scope is empty, and the freeze fallback always
// thaws what it froze (a cgroup left frozen would hold any later member).
func TestPTYScopeDrainReportsLiveScopeAndFreezeThaws(t *testing.T) {
	m := ptyScopedManager(t)
	c := ptyTestOpen(t, m, ptySpec())
	s := m.sessions[c.identity.SessionID]
	start := time.Now()
	if err := s.scope.drain(start.Add(50 * time.Millisecond)); err == nil {
		t.Fatal("drain reported a scope with a live shell as empty")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("drain not bounded by its deadline: %v", took)
	}
	nested := filepath.Join(ptyParentDir(m), s.scope.name, "thaw-check")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(nested)
	fd, err := unix.Open(nested, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = freezeKill(fd, time.Now().Add(time.Second))
	unix.Close(fd)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(nested, "cgroup.freeze")); err != nil || strings.TrimSpace(string(raw)) != "0" {
		t.Fatalf("freeze fallback left the cgroup frozen: %q %v", raw, err)
	}
	if !ptyAlive(s.cmd.Process.Pid) {
		t.Fatal("drain or a sibling freeze touched the live shell")
	}
	if err := os.Remove(nested); err != nil {
		t.Fatal(err)
	}
}
