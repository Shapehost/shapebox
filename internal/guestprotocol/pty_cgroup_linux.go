//go:build linux

package guestprotocol

import (
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Each PTY session runs in its own cgroup v2 leaf below the agent's own cgroup
// (the guest-agent unit sets Delegate=yes). The shell is cloned directly into
// the leaf (CLONE_INTO_CGROUP), so every descendant starts inside it, including
// one that leaves the original process group or session. Close writes
// cgroup.kill, waits until the leaf is unpopulated and removes it.
//
// This is cleanup, not a sandbox: a guest-root process can still write its PID
// into another cgroup. Such a process is not counted as cleaned.
const (
	ptyCgroupPrefix   = "agents-cloud-pty-"
	ptyCgroupDrain    = time.Second
	ptyCgroupMaxDepth = 8
	ptyCgroupMaxNodes = 256
)

var errPTYCgroup = errors.New("PTY cgroup unavailable")

// ptyCgroupOpen opens the agent's own cgroup v2 directory, resolved beneath
// /sys/fs/cgroup without following links. Tests replace it.
var ptyCgroupOpen = func() (int, error) {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return -1, err
	}
	rel, err := parseOwnCgroup(raw)
	if err != nil {
		return -1, err
	}
	root, err := unix.Open("/sys/fs/cgroup", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(root)
	name := "."
	if rel != "/" {
		name = rel[1:]
	}
	return unix.Openat2(root, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
}

// parseOwnCgroup returns the unified (cgroup v2) membership from
// /proc/self/cgroup. A v1-only or malformed membership is refused.
func parseOwnCgroup(raw []byte) (string, error) {
	for _, line := range strings.Split(string(raw), "\n") {
		rel, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		if !strings.HasPrefix(rel, "/") || path.Clean(rel) != rel || strings.ContainsAny(rel, "\x00") {
			return "", errPTYCgroup
		}
		return rel, nil
	}
	return "", errPTYCgroup
}

type ptyCgroups struct{ fd int }

func openPTYCgroups() (*ptyCgroups, error) {
	fd, err := ptyCgroupOpen()
	if err != nil {
		return nil, err
	}
	var fs unix.Statfs_t
	if err = unix.Fstatfs(fd, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		unix.Close(fd)
		return nil, errPTYCgroup
	}
	return &ptyCgroups{fd: fd}, nil
}

// sweep kills and removes session leaves left by an earlier agent epoch. It
// touches only entries with the session prefix.
func (c *ptyCgroups) sweep() error {
	names, err := readDirNames(c.fd)
	if err != nil {
		return err
	}
	var failed error
	for _, name := range names {
		if !strings.HasPrefix(name, ptyCgroupPrefix) {
			continue
		}
		if err = c.kill(name); err != nil && !errors.Is(err, unix.ENOENT) {
			failed = err
			continue
		}
		if err = c.drain(name, time.Now().Add(ptyCgroupDrain)); err != nil {
			failed = err
		}
	}
	return failed
}

// create makes a fresh leaf and returns its name and a directory descriptor for
// SysProcAttr.CgroupFD. The caller closes the descriptor.
func (c *ptyCgroups) create() (string, int, error) {
	token, err := ptyToken()
	if err != nil {
		return "", -1, err
	}
	name := ptyCgroupPrefix + token
	if err = unix.Mkdirat(c.fd, name, 0o700); err != nil {
		return "", -1, err
	}
	fd, err := unix.Openat(c.fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Unlinkat(c.fd, name, unix.AT_REMOVEDIR)
		return "", -1, err
	}
	return name, fd, nil
}

// openLeafFile opens one interface file of a leaf without following links.
func (c *ptyCgroups) openLeafFile(name, file string, flags int) (int, error) {
	leaf, err := unix.Openat(c.fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(leaf)
	return unix.Openat(leaf, file, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

// kill SIGKILLs every process in the leaf and its descendant cgroups.
func (c *ptyCgroups) kill(name string) error {
	fd, err := c.openLeafFile(name, "cgroup.kill", unix.O_WRONLY)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	n, err := unix.Write(fd, []byte("1"))
	if err == nil && n != 1 {
		err = io.ErrShortWrite
	}
	return err
}

// drain waits until the leaf has no live process, then removes it together
// with any (empty) child cgroups a session process created.
func (c *ptyCgroups) drain(name string, deadline time.Time) error {
	for {
		populated, err := c.populated(name)
		if err != nil {
			return err
		}
		if !populated {
			nodes := 0
			return removeCgroupTree(c.fd, name, 0, &nodes)
		}
		if !time.Now().Before(deadline) {
			return errors.New("PTY cgroup still populated")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (c *ptyCgroups) populated(name string) (bool, error) {
	fd, err := c.openLeafFile(name, "cgroup.events", unix.O_RDONLY)
	if err != nil {
		return false, err
	}
	f := os.NewFile(uintptr(fd), "cgroup.events")
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		switch line {
		case "populated 0":
			return false, nil
		case "populated 1":
			return true, nil
		}
	}
	return false, errPTYCgroup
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
