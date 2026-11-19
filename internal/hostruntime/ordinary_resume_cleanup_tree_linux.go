//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"sort"
	"strings"
)

func ordinaryCleanupArtifactTree(ctx context.Context, parent int, name string) (*resumeRetirementTree, error) {
	root, e := retirementOpen(parent, name)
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
		if len(t.objects) >= 128 || st.Mode&06000 != 0 || st.Uid != 0 || (name != "." && !ordinaryCleanupArtifactAllowed(name, st.Mode&unix.S_IFMT)) || name == "." && st.Mode&unix.S_IFMT != unix.S_IFDIR {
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

func ordinaryCleanupArtifactAllowed(name string, mode uint32) bool {
	if mode != unix.S_IFREG {
		return false
	}
	switch name {
	case "root.ext4", "data.ext4", "memory.bin", "state.bin", "manifest.json":
		return true
	}
	return false
}
