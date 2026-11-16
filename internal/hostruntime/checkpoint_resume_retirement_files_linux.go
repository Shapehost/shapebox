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

type resumeRetirementObject struct {
	Name    string `json:"name"`
	Device  uint64 `json:"device"`
	Inode   uint64 `json:"inode"`
	Mode    uint32 `json:"mode"`
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
	Bytes   int64  `json:"bytes"`
	MtimeNS int64  `json:"mtime_ns"`
	CtimeNS int64  `json:"ctime_ns"`
	SHA256  string `json:"sha256,omitempty"`
}
type resumeRetirementPinned struct {
	object resumeRetirementObject
	fd     int
}
type resumeRetirementTree struct {
	objects []resumeRetirementPinned
	root    int
	bytes   int64
}

func retirementStat(name string, st unix.Stat_t) resumeRetirementObject {
	return resumeRetirementObject{Name: name, Device: uint64(st.Dev), Inode: st.Ino, Mode: st.Mode, UID: st.Uid, GID: st.Gid, Bytes: st.Size, MtimeNS: st.Mtim.Nano(), CtimeNS: st.Ctim.Nano()}
}
func (t *resumeRetirementTree) Close() {
	for _, o := range t.objects {
		unix.Close(o.fd)
	}
	t.objects = nil
}
func (t *resumeRetirementTree) Inventory() []resumeRetirementObject {
	out := make([]resumeRetirementObject, 0, len(t.objects))
	for _, v := range t.objects {
		out = append(out, v.object)
	}
	return out
}
func retirementOpen(parent int, name string) (int, error) {
	return unix.Openat2(parent, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
}
func retirementTree(ctx context.Context, parent int, name string, uid uint32) (*resumeRetirementTree, error) {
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
		if len(t.objects) >= 128 || st.Mode&06000 != 0 || st.Uid != 0 && st.Uid != uid || (st.Mode&unix.S_IFMT != unix.S_IFDIR && st.Mode&unix.S_IFMT != unix.S_IFREG) {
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
		} else {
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
				child, e := retirementOpen(fd, n)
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
		if e := unix.Fsync(fd); e != nil {
			return e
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

type checkpointRetirementReader struct {
	ctx context.Context
	r   io.Reader
}

func (r checkpointRetirementReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(p)
}
func (t *resumeRetirementTree) Revalidate() error { return t.revalidate(false) }
func (t *resumeRetirementTree) revalidate(renamed bool) error {
	for _, v := range t.objects {
		var held, named unix.Stat_t
		if unix.Fstat(v.fd, &held) != nil {
			return ErrRecoveryRequired
		}
		expected := v.object
		expected.SHA256 = ""
		actual := retirementStat(v.object.Name, held)
		if renamed && expected.Name == "." {
			actual.CtimeNS = expected.CtimeNS
		}
		if actual != expected {
			return ErrRecoveryRequired
		}
		if unix.Fstatat(t.root, v.object.Name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return ErrRecoveryRequired
		}
		actual = retirementStat(v.object.Name, named)
		if renamed && expected.Name == "." {
			actual.CtimeNS = expected.CtimeNS
		}
		if actual != expected {
			return ErrRecoveryRequired
		}
	}
	return nil
}
