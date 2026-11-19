//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func ordinaryDisposalAllowed(path, id string, kind uint32) bool {
	parts := strings.Split(path, "/")
	if len(parts) >= 3 && parts[0] == "jails" && parts[1] == "firecracker" && parts[2] != id {
		return false
	}
	jail := filepath.Join("jails", "firecracker", id, "root")
	if path == filepath.Join(jail, "checkpoint-memory.bin") || path == filepath.Join(jail, "checkpoint-state.bin") {
		return kind == unix.S_IFREG
	}
	return deleteAllowed(path, kind)
}
func ordinaryDisposalOpen(parent int, name string) (int, error) {
	// Pin non-regular nodes without opening their device or socket endpoint.
	fd, err := unix.Openat2(parent, name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		unix.Close(fd)
		return -1, ErrRecoveryRequired
	}
	if st.Mode&unix.S_IFMT == unix.S_IFREG || st.Mode&unix.S_IFMT == unix.S_IFDIR {
		readable, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			unix.Close(fd)
			return -1, err
		}
		var other unix.Stat_t
		if unix.Fstat(readable, &other) != nil || st.Dev != other.Dev || st.Ino != other.Ino {
			unix.Close(fd)
			unix.Close(readable)
			return -1, ErrRecoveryRequired
		}
		unix.Close(fd)
		return readable, nil
	}
	return fd, nil
}
func ordinaryDisposalTree(ctx context.Context, parent int, name string, uid uint32) (*resumeRetirementTree, error) {
	root, e := retirementOpen(parent, name)
	id := name
	if e != nil {
		return nil, e
	}
	t := &resumeRetirementTree{root: root}
	var visit func(int, string) error
	visit = func(fd int, name string) error {
		if e := ctx.Err(); e != nil {
			unix.Close(fd)
			return e
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil {
			unix.Close(fd)
			return ErrRecoveryRequired
		}
		if len(t.objects) >= 128 || st.Mode&06000 != 0 || st.Uid != 0 && st.Uid != uid || (name != "." && !ordinaryDisposalAllowed(name, id, st.Mode&unix.S_IFMT)) || name == "." && st.Mode&unix.S_IFMT != unix.S_IFDIR {
			unix.Close(fd)
			return ErrRecoveryRequired
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR && st.Nlink != 1 {
			unix.Close(fd)
			return ErrRecoveryRequired
		}
		o := resumeRetirementPinned{object: retirementStat(name, st), fd: fd}
		t.objects = append(t.objects, o)
		index := len(t.objects) - 1
		if st.Mode&unix.S_IFMT == unix.S_IFREG {
			if st.Nlink != 1 || st.Size < 0 || st.Size > 16<<30 || t.bytes+st.Size > 32<<30 {
				return ErrRecoveryRequired
			}
			t.bytes += st.Size
			dup, e := unix.Dup(fd)
			if e != nil {
				return e
			}
			f := os.NewFile(uintptr(dup), name)
			h := sha256.New()
			_, e = io.CopyBuffer(h, checkpointRetirementReader{ctx, io.LimitReader(f, st.Size+1)}, make([]byte, 64<<10))
			f.Close()
			if e != nil {
				return e
			}
			t.objects[index].object.SHA256 = hex.EncodeToString(h.Sum(nil))
		} else if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			dup, e := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if e != nil {
				return e
			}
			f := os.NewFile(uintptr(dup), name)
			entries, e := f.ReadDir(129)
			f.Close()
			if e != nil && e != io.EOF {
				return e
			}
			if len(entries) > 128 {
				return ErrRecoveryRequired
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			for _, entry := range entries {
				n := entry.Name()
				if n == "." || n == ".." || strings.Contains(n, "/") {
					return ErrRecoveryRequired
				}
				child, e := ordinaryDisposalOpen(fd, n)
				if e != nil {
					return e
				}
				path := n
				if name != "." {
					path = name + "/" + n
				}
				if e = visit(child, path); e != nil {
					return e
				}
			}
		}
		// A historical partial clone may have failed before its original fsync.
		// Establish data and child-entry durability during preparation, never
		// by spending the short mutation grant on potentially slow writeback.
		if st.Mode&unix.S_IFMT == unix.S_IFREG || st.Mode&unix.S_IFMT == unix.S_IFDIR {
			if e := durableSyncFD(fd, "pin:"+name); e != nil {
				return e
			}
		}
		var after unix.Stat_t
		if unix.Fstat(fd, &after) != nil || retirementStat(name, after) != o.object {
			return ErrRecoveryRequired
		}
		return nil
	}
	if e = visit(root, "."); e != nil {
		t.Close()
		return nil, e
	}
	return t, nil
}
