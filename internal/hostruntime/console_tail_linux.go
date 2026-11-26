//go:build linux

package hostruntime

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Guest console tail (CKP-12). The jailed Firecracker process writes the
// guest serial console (and the VMM's own log lines) to its stdout/stderr,
// which serialBound used to count and discard. consoleTail keeps a bounded,
// rotated, escaped tail of those bytes on the node's disk, so the last console
// output before a failed resume survives a helper or VM death.
//
// Layout: <consoleDiagnosticsRoot>/<owner>/<runtime>.log and <runtime>.log.1,
// directories 0700 and files 0600, all root-owned. <owner> is the fleet owner
// operation ID of the runtime's workspace ("base" for a non-fleet profile).
//
// The tail is kept outside the protected runtime workspace on purpose: the
// reboot inventory, the reboot graph and every disposal enumerate each owner
// directory exactly and refuse an unknown family or file, and the reboot
// graph's node kinds are a frozen wire contract. A file there would refuse
// reboot recovery and teardown for every owner that ever ran a guest.
//
// Guest bytes are untrusted. They are never parsed or interpreted; every byte
// except printable ASCII, '\n' and '\t' (and the backslash itself) is written
// as \xNN, so the file is safe to print on a terminal. The tail is node-local
// diagnostics only: it never enters a helper response, a node report or the
// control plane.
//
// Writes are plain appends without fsync: a process death keeps everything
// written, a host crash may lose the last page-cache writes. Any I/O failure
// disables the tail for this runtime and never affects the runtime itself.
var consoleDiagnosticsRoot = "/var/lib/agents-cloud-helper/console"

const (
	// consoleTailFileBytes bounds one file; a runtime keeps at most two.
	consoleTailFileBytes = 32 << 10
	// consoleTailRuntimesPerOwner bounds the runtimes kept per owner.
	consoleTailRuntimesPerOwner = 4
	// consoleTailOwners bounds the owner directories kept on the node.
	consoleTailOwners = 64
)

type consoleTail struct {
	mu       sync.Mutex
	path     string
	size     int
	disabled bool
}

// openConsoleTail prepares the tail of one runtime, or returns nil when the
// identifiers are not opaque IDs or the diagnostics directory is unusable.
func openConsoleTail(workspace, runtimeID string) *consoleTail {
	if !operationPattern.MatchString(runtimeID) {
		return nil
	}
	owner := "base"
	if filepath.Base(filepath.Dir(workspace)) == "fleet" {
		owner = filepath.Base(workspace)
		if !operationPattern.MatchString(owner) {
			return nil
		}
	}
	root := filepath.Clean(consoleDiagnosticsRoot)
	if e := consoleTailDirectory(root, true); e != nil {
		return nil
	}
	dir := filepath.Join(root, owner)
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		pruneConsoleTail(root, consoleTailOwners-1, true)
	}
	if e := consoleTailDirectory(dir, false); e != nil {
		return nil
	}
	pruneConsoleTail(dir, consoleTailRuntimesPerOwner-1, false, runtimeID)
	t := &consoleTail{path: filepath.Join(dir, runtimeID+".log")}
	// A runtime ID never restarts; an existing file is an earlier tail of the
	// same ID and is kept as the rotated half.
	if st, e := os.Lstat(t.path); e == nil {
		if !st.Mode().IsRegular() || unix.Rename(t.path, t.path+".1") != nil {
			return nil
		}
	}
	if t.create() != nil {
		return nil
	}
	return t
}

// consoleTailDirectory creates dir (and, for the root, its parents) as a
// root-owned 0700 directory and refuses anything else, including symlinks.
// Every parent is checked before anything is created below it, so a planted
// parent symlink is refused without a directory being made through it
// (#655 review).
func consoleTailDirectory(dir string, root bool) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("console tail directory must be absolute and clean")
	}
	if e := trustedParents(filepath.Dir(dir), root); e != nil {
		return e
	}
	if e := unix.Mkdir(dir, 0700); e != nil && !errors.Is(e, unix.EEXIST) {
		return e
	}
	var st unix.Stat_t
	if e := unix.Lstat(dir, &st); e != nil {
		return e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		return errors.New("console tail directory is not private")
	}
	return nil
}

// trustedParents refuses a parent that another user could replace. It walks
// from "/" down to path, checking each element with lstat before the next one
// is looked at; with create, a missing element is made (0700) and checked
// before anything is made below it. A checked element is a directory that only
// root or the helper can change, so the elements below it stay as checked.
func trustedParents(path string, create bool) error {
	var chain []string
	for p := path; ; p = filepath.Dir(p) {
		chain = append(chain, p)
		if p == "/" {
			break
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		p := chain[i]
		var st unix.Stat_t
		e := unix.Lstat(p, &st)
		if create && errors.Is(e, unix.ENOENT) {
			if e = unix.Mkdir(p, 0700); e == nil || errors.Is(e, unix.EEXIST) {
				e = unix.Lstat(p, &st)
			}
		}
		if e != nil {
			return e
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) || st.Mode&0022 != 0 && st.Mode&unix.S_ISVTX == 0 {
			return errors.New("console tail parent is not protected")
		}
	}
	return nil
}

func (t *consoleTail) create() error {
	fd, e := unix.Open(t.path, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		return errors.New("console tail is not a private regular file")
	}
	t.size = 0
	return unix.Fchmod(fd, 0600)
}

// write appends the escaped form of p, rotating at consoleTailFileBytes.
// It never fails the caller.
func (t *consoleTail) write(p []byte) {
	if t == nil || len(p) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.disabled {
		return
	}
	out := escapeConsole(p)
	if len(out) > consoleTailFileBytes {
		start := len(out) - consoleTailFileBytes
		// Every backslash in out starts a 4-byte \xNN escape: never keep a
		// partial one.
		for i := 1; i <= 3 && start-i >= 0; i++ {
			if out[start-i] == '\\' {
				start += 4 - i
				break
			}
		}
		out = out[start:]
	}
	if t.size+len(out) > consoleTailFileBytes {
		if unix.Rename(t.path, t.path+".1") != nil || t.create() != nil {
			t.disabled = true
			return
		}
	}
	fd, e := unix.Open(t.path, unix.O_WRONLY|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		t.disabled = true
		return
	}
	defer unix.Close(fd)
	for len(out) > 0 {
		n, e := unix.Write(fd, out)
		if e != nil || n <= 0 {
			t.disabled = true
			return
		}
		t.size += n
		out = out[n:]
	}
}

// escapeConsole maps untrusted bytes to a terminal-safe form.
func escapeConsole(p []byte) []byte {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, len(p))
	for _, b := range p {
		if b == '\n' || b == '\t' || (b >= 0x20 && b < 0x7f && b != '\\') {
			out = append(out, b)
			continue
		}
		out = append(out, '\\', 'x', hex[b>>4], hex[b&15])
	}
	return out
}

// pruneConsoleTail keeps at most keep entries of dir (owner directories when
// owners is set, runtimes otherwise), removing the oldest first. Only names
// this file creates are touched; anything else is left alone.
func pruneConsoleTail(dir string, keep int, owners bool, exclude ...string) {
	entries, e := os.ReadDir(dir)
	if e != nil {
		return
	}
	type item struct {
		name  string
		mtime int64
	}
	latest := map[string]int64{}
	for _, entry := range entries {
		name := entry.Name()
		key := name
		if owners {
			if name != "base" && !operationPattern.MatchString(name) {
				continue
			}
		} else {
			key = strings.TrimSuffix(strings.TrimSuffix(name, ".1"), ".log")
			if !operationPattern.MatchString(key) || (name != key+".log" && name != key+".log.1") {
				continue
			}
		}
		var st unix.Stat_t
		if unix.Lstat(filepath.Join(dir, name), &st) != nil {
			continue
		}
		if mt := st.Mtim.Nano(); mt > latest[key] {
			latest[key] = mt
		}
	}
	for _, x := range exclude {
		delete(latest, x)
	}
	items := make([]item, 0, len(latest))
	for k, v := range latest {
		items = append(items, item{k, v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].mtime != items[j].mtime {
			return items[i].mtime < items[j].mtime
		}
		return items[i].name < items[j].name
	})
	// A victim that cannot be removed (an owner directory holding a foreign
	// file) does not count, so the bound still holds for removable entries.
	excess := len(items) - keep
	for _, it := range items {
		if excess <= 0 || keep < 0 {
			break
		}
		if owners {
			sub := filepath.Join(dir, it.name)
			var st unix.Stat_t
			if unix.Lstat(sub, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
				continue
			}
			pruneConsoleTail(sub, 0, false)
			if unix.Rmdir(sub) == nil {
				excess--
			}
			continue
		}
		for _, suffix := range []string{".log", ".log.1"} {
			removeConsoleTailFile(filepath.Join(dir, it.name+suffix))
		}
		excess--
	}
}

func removeConsoleTailFile(path string) {
	var st unix.Stat_t
	if unix.Lstat(path, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
		_ = unix.Unlink(path)
	}
}
