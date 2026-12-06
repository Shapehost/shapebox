//go:build linux

package guestprotocol

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// BRW-31: each PTY session runs in its own transient systemd scope,
// agents-cloud-pty-<32 hex>.scope in agents-cloud-pty.slice. The shell is
// started through `systemd-run --scope`, which moves itself into the new scope
// and then execs the shell, so the shell and every descendant start inside the
// scope, including one that later leaves the process group or session (job
// control, setsid, double-fork daemons). On close or natural exit the agent
// writes cgroup.kill (or, before Linux 5.14, freezes the scope, SIGKILLs every
// member and thaws it) and waits, bounded, until the scope is unpopulated.
// systemd then garbage-collects the empty scope. At start the agent kills every
// scope left in the slice by an earlier agent process; it never adopts one.
//
// The unit and slice names are agent constants plus 128 random bits; no tenant
// input reaches them. Without cgroup v2 or systemd-run, or when systemd-run
// fails, the session refuses to start (io_failed): there is no unscoped
// fallback. No builder or unit change is needed: a transient scope is created
// by systemd itself, so the guest-agent unit needs no Delegate=.
//
// This is cleanup, not a sandbox. The shell runs as guest root, and guest root
// can move a process to another cgroup (or start its own systemd-run unit),
// which this does not clean (BRW-38: guest root is outside the trust boundary).
const (
	ptyScopePrefix = "agents-cloud-pty-"
	ptyScopeSuffix = ".scope"
	ptySlice       = "agents-cloud-pty.slice"
	// systemd nests a dash-separated slice below each of its prefixes
	// (systemd.slice(5)), so this is the slice's directory below the cgroup2 mount.
	ptySliceDir     = "agents.slice/agents-cloud.slice/agents-cloud-pty.slice"
	ptyCgroupDrain  = time.Second
	ptyPlaceTimeout = 2 * time.Second
	ptySweepTimeout = 2 * time.Second
	ptySweepMax     = 256
	// Bounds for walking a scope's child cgroups (guest root may create some).
	ptyCgroupMaxDepth = 8
	ptyCgroupMaxNodes = 256
)

var errPTYCgroup = errors.New("PTY cgroup unavailable")

// Fixed product paths; tests point them elsewhere to check failing closed.
var (
	ptySystemdRun  = "/usr/bin/systemd-run"
	ptyCgroupMount = "/sys/fs/cgroup"
)

// ptyCgroupKillFile is the cgroup v2 kill file (Linux 5.14); tests rename it to
// exercise the freeze fallback.
var ptyCgroupKillFile = "cgroup.kill"

type ptyPlacement int

const (
	// ptyPlaceSystemd: the product placement, a transient systemd scope.
	ptyPlaceSystemd ptyPlacement = iota
	// ptyPlaceClone: tests only. The agent creates the session cgroup itself in
	// a delegated test cgroup and clones the shell into it (CLONE_INTO_CGROUP),
	// for test hosts without systemd as init.
	ptyPlaceClone
)

// ptyCgroups is where session cgroups live: parent is a directory below the
// cgroup2 mount (ptySliceDir in the product), as /proc/<pid>/cgroup names it.
type ptyCgroups struct {
	root   int
	parent string
	place  ptyPlacement
}

// productPTYCgroups is the guest agent's configuration.
func productPTYCgroups() (*ptyCgroups, error) { return openPTYCgroups(ptySliceDir, ptyPlaceSystemd) }

func openPTYCgroups(parent string, place ptyPlacement) (*ptyCgroups, error) {
	if parent == "" || strings.HasPrefix(parent, "/") || cleanRel(parent) != parent {
		return nil, errPTYCgroup
	}
	if place == ptyPlaceSystemd {
		var st unix.Stat_t
		if err := unix.Stat(ptySystemdRun, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o111 == 0 {
			return nil, errPTYCgroup
		}
	}
	root, err := unix.Open(ptyCgroupMount, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if !isCgroup2(root) {
		unix.Close(root)
		return nil, errPTYCgroup
	}
	return &ptyCgroups{root: root, parent: parent, place: place}, nil
}

func cleanRel(p string) string {
	parts := strings.Split(p, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return ""
		}
	}
	return p
}

func isCgroup2(fd int) bool {
	var fs unix.Statfs_t
	return unix.Fstatfs(fd, &fs) == nil && fs.Type == unix.CGROUP2_SUPER_MAGIC
}

// openParent opens the directory holding the session cgroups, beneath the
// cgroup2 mount without following links. ENOENT means no session ever ran.
func (c *ptyCgroups) openParent() (int, error) {
	fd, err := unix.Openat2(c.root, c.parent, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return -1, err
	}
	if !isCgroup2(fd) {
		unix.Close(fd)
		return -1, errPTYCgroup
	}
	return fd, nil
}

// ptyScopeName returns a fresh unit name from agent randomness only.
func ptyScopeName() (string, error) {
	token, err := ptyToken()
	if err != nil {
		return "", err
	}
	return ptyScopePrefix + token + ptyScopeSuffix, nil
}

// isPTYScopeName accepts exactly the names ptyScopeName makes.
func isPTYScopeName(name string) bool {
	token, ok := strings.CutPrefix(name, ptyScopePrefix)
	if !ok {
		return false
	}
	token, ok = strings.CutSuffix(token, ptyScopeSuffix)
	if !ok || len(token) != 32 {
		return false
	}
	for _, r := range token {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// systemdRunArgs is the argv that starts the shell inside its own scope.
// systemd-run --scope registers itself as the scope's only process and then
// execs the command, so the shell never runs outside the scope.
func systemdRunArgs(name string, shell ...string) []string {
	return append([]string{ptySystemdRun, "--scope", "--quiet", "--no-ask-password", "--collect", "--slice=" + ptySlice, "--unit=" + name, "--"}, shell...)
}

// ptyScope is one session's cgroup, held open by a directory descriptor so
// that later operations never resolve its name again.
type ptyScope struct {
	c    *ptyCgroups
	name string
	dir  int
}

// prepareClone creates the session cgroup for the test placement and returns
// a descriptor for SysProcAttr.CgroupFD.
func (c *ptyCgroups) prepareClone(name string) (int, error) {
	parent, err := c.openParent()
	if err != nil {
		return -1, err
	}
	defer unix.Close(parent)
	if err = unix.Mkdirat(parent, name, 0o700); err != nil {
		return -1, err
	}
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)
		return -1, err
	}
	return fd, nil
}

// awaitPlacement waits, bounded, until the started process is a member of the
// session cgroup, and opens that cgroup. A process that exits first (systemd-run
// failed) or a cgroup that never appears is a start failure.
func (c *ptyCgroups) awaitPlacement(name string, pid, pidfd int) (*ptyScope, error) {
	want := []byte("0::/" + c.parent + "/" + name + "\n")
	deadline := time.Now().Add(ptyPlaceTimeout)
	for delay := time.Millisecond; ; delay = min(2*delay, 20*time.Millisecond) {
		poll := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
		if n, err := unix.Poll(poll, 0); err != nil && !errors.Is(err, unix.EINTR) {
			return nil, err
		} else if n > 0 {
			return nil, errors.New("PTY scope process exited before placement")
		}
		raw, err := readProcCgroup(pid)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(raw, want) {
			break
		}
		if !time.Now().Before(deadline) {
			return nil, errors.New("PTY scope placement timed out")
		}
		time.Sleep(delay)
	}
	parent, err := c.openParent()
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	dir, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return &ptyScope{c: c, name: name, dir: dir}, nil
}

// readProcCgroup reads /proc/<pid>/cgroup through descriptors; pid is a live,
// unreaped child of the agent, so it cannot name another process.
func readProcCgroup(pid int) ([]byte, error) {
	proc, err := unix.Open("/proc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(proc)
	dir, err := unix.Openat(proc, strconv.Itoa(pid), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	return readAt(dir, "cgroup", 4096)
}

func readAt(dir int, name string, limit int64) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

func writeAt(dir int, name, value string) error {
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	n, err := unix.Write(fd, []byte(value))
	if err == nil && n != len(value) {
		err = io.ErrShortWrite
	}
	return err
}

// events reads cgroup.events. gone reports a cgroup that was already removed
// (the kernel refuses to remove a populated cgroup, so it was empty).
func cgroupEvents(dir int) (populated, frozen, gone bool, err error) {
	raw, err := readAt(dir, "cgroup.events", 4096)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV) {
		return false, false, true, nil
	}
	if err != nil {
		return false, false, false, err
	}
	seen := false
	for _, line := range strings.Split(string(raw), "\n") {
		switch line {
		case "populated 0":
			seen = true
		case "populated 1":
			populated, seen = true, true
		case "frozen 1":
			frozen = true
		}
	}
	if !seen {
		return false, false, false, errPTYCgroup
	}
	return populated, frozen, false, nil
}

// kill SIGKILLs every process in the session cgroup and its child cgroups.
func (s *ptyScope) kill(deadline time.Time) error {
	return killCgroup(s.dir, deadline)
}

func killCgroup(dir int, deadline time.Time) error {
	err := writeAt(dir, ptyCgroupKillFile, "1")
	if !errors.Is(err, unix.ENOENT) {
		return err
	}
	if _, _, gone, err := cgroupEvents(dir); err != nil || gone {
		return err
	}
	return freezeKill(dir, deadline)
}

// freezeKill is the fallback without cgroup.kill: freeze the cgroup so nothing
// in it can fork, SIGKILL every member through a pidfd, then thaw it so the
// signals are delivered.
func freezeKill(dir int, deadline time.Time) error {
	if err := writeAt(dir, "cgroup.freeze", "1"); err != nil {
		if _, _, gone, _ := cgroupEvents(dir); gone {
			return nil
		}
		return err
	}
	defer func() { _ = writeAt(dir, "cgroup.freeze", "0") }()
	for {
		populated, frozen, gone, err := cgroupEvents(dir)
		if err != nil || gone || !populated {
			return err
		}
		if frozen {
			break
		}
		if !time.Now().Before(deadline) {
			return errors.New("PTY cgroup did not freeze")
		}
		time.Sleep(5 * time.Millisecond)
	}
	nodes := 0
	return signalTree(dir, 0, &nodes)
}

func signalTree(dir, depth int, nodes *int) error {
	*nodes++
	if depth > ptyCgroupMaxDepth || *nodes > ptyCgroupMaxNodes {
		return errPTYCgroup
	}
	raw, err := readAt(dir, "cgroup.procs", 1<<20)
	if err != nil {
		return err
	}
	for _, field := range strings.Fields(string(raw)) {
		pid, err := strconv.Atoi(field)
		if err != nil || pid < 1 || strconv.Itoa(pid) != field {
			return errPTYCgroup
		}
		// The cgroup is frozen: a member cannot exit or be replaced on its own.
		pidfd, err := unix.PidfdOpen(pid, 0)
		if errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			return err
		}
		err = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
		unix.Close(pidfd)
		if err != nil && !errors.Is(err, unix.ESRCH) {
			return err
		}
	}
	return eachChildCgroup(dir, func(child int) error { return signalTree(child, depth+1, nodes) })
}

func eachChildCgroup(dir int, fn func(int) error) error {
	names, err := readDirNames(dir)
	if err != nil {
		return err
	}
	for _, name := range names {
		var st unix.Stat_t
		if unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue // interface files, not child cgroups
		}
		child, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		err = fn(child)
		unix.Close(child)
		if err != nil {
			return err
		}
	}
	return nil
}

// drain waits until the session cgroup has no live process. A process held in
// the kernel past the deadline is a cleanup error, not a cleanup claim.
func (s *ptyScope) drain(deadline time.Time) error {
	return drainCgroup(s.dir, deadline)
}

func drainCgroup(dir int, deadline time.Time) error {
	for {
		populated, _, gone, err := cgroupEvents(dir)
		if err != nil || gone || !populated {
			return err
		}
		if !time.Now().Before(deadline) {
			return errors.New("PTY cgroup still populated")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// release closes the session cgroup. systemd collects an empty scope itself;
// the test placement removes the cgroup it created.
func (s *ptyScope) release() error {
	defer unix.Close(s.dir)
	if s.c.place != ptyPlaceClone {
		return nil
	}
	return s.c.removeClone(s.name)
}

func (c *ptyCgroups) removeClone(name string) error {
	parent, err := c.openParent()
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	nodes := 0
	return removeCgroupTree(parent, name, 0, &nodes)
}

// sweep kills every session scope left by an earlier agent process. Only exact
// session names in the session parent are touched; nothing is adopted. Bounded
// by ptySweepMax scopes and ptySweepTimeout overall.
func (c *ptyCgroups) sweep() error {
	parent, err := c.openParent()
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	names, err := readDirNames(parent)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(ptySweepTimeout)
	var failed error
	count := 0
	for _, name := range names {
		if !isPTYScopeName(name) {
			continue
		}
		if count++; count > ptySweepMax {
			return errors.New("too many PTY scopes to sweep")
		}
		dir, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			failed = err
			continue
		}
		if err = killCgroup(dir, deadline); err == nil {
			err = drainCgroup(dir, deadline)
		}
		unix.Close(dir)
		if err == nil && c.place == ptyPlaceClone {
			nodes := 0
			err = removeCgroupTree(parent, name, 0, &nodes)
		}
		if err != nil && !errors.Is(err, unix.ENOENT) {
			failed = err
		}
	}
	return failed
}

func removeCgroupTree(dirfd int, name string, depth int, nodes *int) error {
	*nodes++
	if depth > ptyCgroupMaxDepth || *nodes > ptyCgroupMaxNodes {
		return errPTYCgroup
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	children, err := readDirNames(fd)
	if err == nil {
		for _, child := range children {
			var st unix.Stat_t
			if unix.Fstatat(fd, child, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
				continue // interface files, not child cgroups
			}
			if err = removeCgroupTree(fd, child, depth+1, nodes); err != nil {
				break
			}
		}
	}
	unix.Close(fd)
	if err != nil {
		return err
	}
	return unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR)
}

func readDirNames(fd int) ([]string, error) {
	dup, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dup), "cgroup")
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	return names, nil
}
