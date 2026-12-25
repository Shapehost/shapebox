//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/shapehost/shapebox/internal/hostpath"
	"golang.org/x/sys/unix"
)

func resourceReadAt(fd int, name string, limit int) ([]byte, error) {
	n, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(n), name)
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, int64(limit+1)))
	if e != nil || len(b) > limit {
		return nil, errors.New("invalid bounded resource input")
	}
	return b, nil
}
func resourceNodeIdentity(helperSHA, helperExe string) (resourceProcessIdentity, error) {
	var out resourceProcessIdentity
	raw, e := generationRead("/sys/fs/cgroup"+resourceNodeCgroup+"/cgroup.procs", 4096)
	if e != nil {
		return out, e
	}
	ids := strings.Fields(string(raw))
	if len(ids) != 1 {
		return out, errors.New("node cgroup must contain exactly one process")
	}
	pid, e := strconv.Atoi(ids[0])
	if e != nil || pid <= 0 {
		return out, ErrInvalid
	}
	dir, e := unix.Open(fmt.Sprintf("/proc/%d", pid), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return out, e
	}
	defer unix.Close(dir)
	raw, e = resourceReadAt(dir, "status", 65536)
	if e != nil {
		return out, e
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "Uid:" || f[0] == "Gid:" {
			if seen[f[0]] || len(f) != 5 {
				return out, ErrInvalid
			}
			seen[f[0]] = true
			for _, v := range f[1:] {
				if v != "61002" {
					return out, errors.New("unexpected node credentials")
				}
			}
		}
	}
	if len(seen) != 2 {
		return out, ErrInvalid
	}
	raw, e = resourceReadAt(dir, "cgroup", 4096)
	if e != nil || strings.TrimSpace(string(raw)) != "0::"+resourceNodeCgroup {
		return out, errors.New("node membership differs")
	}
	raw, e = resourceReadAt(dir, "stat", 65536)
	if e != nil {
		return out, e
	}
	i := strings.LastIndex(string(raw), ") ")
	if i < 0 {
		return out, ErrInvalid
	}
	f := strings.Fields(string(raw[i+2:]))
	if len(f) < 20 {
		return out, ErrInvalid
	}
	start, e := strconv.ParseUint(f[19], 10, 64)
	if e != nil || start == 0 || strconv.FormatUint(start, 10) != f[19] {
		return out, ErrInvalid
	}
	if !digestPattern.MatchString(helperSHA) {
		return out, ErrInvalid
	}
	expected, e := hostpath.Join("/opt/shapebox-services/releases", helperSHA, "node-agent")
	if e != nil {
		return out, e
	}
	if e = trusted(expected, false); e != nil {
		return out, e
	}
	installed, e := os.Stat(expected)
	if e != nil {
		return out, e
	}
	self, e := os.Stat(helperExe)
	if e != nil || !os.SameFile(installed, self) {
		return out, errors.New("helper is not the approved installed release")
	}
	exe, e := unix.Openat(dir, "exe", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if e != nil {
		return out, e
	}
	nodeFile := os.NewFile(uintptr(exe), "node-exe")
	defer nodeFile.Close()
	var st unix.Stat_t
	if e = unix.Fstat(exe, &st); e != nil {
		return out, e
	}
	info, e := nodeFile.Stat()
	if e != nil || !os.SameFile(installed, info) {
		return out, errors.New("node executable differs from helper")
	}
	return resourceProcessIdentity{pid, f[19], uint64(st.Dev), st.Ino}, nil
}
func resourceMemTotal(raw []byte) (uint64, error) {
	var total uint64
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "MemTotal:" {
			continue
		}
		if total != 0 || len(f) != 3 || f[2] != "kB" {
			return 0, ErrInvalid
		}
		n, e := strconv.ParseUint(f[1], 10, 63)
		if e != nil || n == 0 || n > ((1<<63)-1)/1024 {
			return 0, ErrInvalid
		}
		total = n * 1024
	}
	if total == 0 {
		return 0, ErrInvalid
	}
	return total, nil
}
func observeResourceEnvelope(ctx context.Context, c resourceEnvelopeConfig, helperSHA string) (*ResourceEnvelope, error) {
	return observeResourceEnvelopeFor(ctx, c, helperSHA, "/proc/self/exe")
}

func observeResourceEnvelopeFor(ctx context.Context, c resourceEnvelopeConfig, helperSHA, helperExe string) (*ResourceEnvelope, error) {
	var fs unix.Statfs_t
	if e := unix.Statfs("/proc", &fs); e != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, ErrInvalid
	}
	dirs := make([]int, 0, len(resourceCgroupPaths))
	identities := make([][2]uint64, 0, len(resourceCgroupPaths))
	defer func() {
		for _, fd := range dirs {
			unix.Close(fd)
		}
	}()
	for _, path := range resourceCgroupPaths {
		full := filepath.Join("/sys/fs/cgroup", path)
		if e := trusted(full, true); e != nil {
			return nil, e
		}
		fd, e := unix.Open(full, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return nil, e
		}
		dirs = append(dirs, fd)
		var st unix.Stat_t
		if e = unix.Fstat(fd, &st); e != nil {
			return nil, e
		}
		if e = unix.Fstatfs(fd, &fs); e != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
			return nil, ErrInvalid
		}
		identities = append(identities, [2]uint64{uint64(st.Dev), st.Ino})
	}
	read := func(ctx context.Context) (resourceRead, error) {
		var r resourceRead
		r.CgroupIdentities = append([][2]uint64(nil), identities...)
		var e error
		r.Node, e = resourceNodeIdentity(helperSHA, helperExe)
		if e != nil {
			return r, e
		}
		raw, e := generationRead("/proc/meminfo", 65536)
		if e != nil {
			return r, e
		}
		r.HostTotal, e = resourceMemTotal(raw)
		if e != nil {
			return r, e
		}
		for i, path := range resourceCgroupPaths {
			if e = ctx.Err(); e != nil {
				return r, e
			}
			full := filepath.Join("/sys/fs/cgroup", path)
			if e = trusted(full, true); e != nil {
				return r, e
			}
			var current unix.Stat_t
			if e = unix.Lstat(full, &current); e != nil || [2]uint64{uint64(current.Dev), current.Ino} != identities[i] {
				return r, errors.New("resource cgroup replaced")
			}
			values, e := resourceMemoryControls(dirs[i], i == 0)
			if e != nil {
				return r, e
			}
			r.Cgroups = append(r.Cgroups, ResourceCgroup{path, values[0], values[1]})
		}
		finalNode, e := resourceNodeIdentity(helperSHA, helperExe)
		if e != nil || finalNode != r.Node {
			return r, errors.New("node changed during resource read")
		}
		return r, nil
	}
	return checkedResourceEnvelope(ctx, c, helperSHA, read)
}

func resourceMemoryControls(fd int, root bool) ([]string, error) {
	values := []string{}
	for _, name := range []string{"memory.max", "memory.swap.max"} {
		raw, e := resourceReadAt(fd, name, 64)
		if root && errors.Is(e, unix.ENOENT) {
			values = append(values, "max")
			continue
		}
		if e != nil {
			return nil, e
		}
		if root {
			return nil, errors.New("unexpected root cgroup memory controller files")
		}
		values = append(values, strings.TrimSpace(string(raw)))
	}
	return values, nil
}
