//go:build linux

package hostruntime

// Crash-consistency model for the hostruntime ownership-transfer journals
// (M5-05), adapted from internal/checkpoint/durable_model_linux_test.go.
//
// An hjRecorder is installed as durableHook. Before every non-write operation
// it walks the modelled trees (what survives process death: page cache and
// dentry cache) and records them together with a durable model that changes
// only at successful barriers:
//
//   - a successful fsync of a file makes that inode's current bytes durable,
//     unless an earlier fsync of the same inode failed (see poisoning below);
//   - a successful fsync of a directory makes its current listing durable.
//
// Poisoning. On Linux a failed data fsync may leave the dirty pages marked
// clean while the page cache keeps returning the new bytes, and the error is
// reported only once: a later fsync of the same inode returns success without
// writing anything. The model therefore marks an inode poisoned after any
// failed (or injected-failure) fsync; later fsyncs of it make nothing durable
// until it is truncated to zero (which drops the pages; new writes dirty
// fresh pages). This is stricter than internal/checkpoint's model, which
// never retries a data fsync. Directory fsync failures follow #439's
// assumption (metadata write-back errors are sticky on ext4/xfs/btrfs, so a
// later directory fsync that succeeds is trusted).
//
// For every recorded point the model enumerates the on-disk states a power cut
// may leave: each directory's durable listing plus any subset of its unsynced
// name changes (a rename is atomic: removal and addition of the same inode in
// one directory form one group), and unsynced file data lost, torn or fully
// written (one choice per state). The states are checked analytically against
// the sequence's invariants; they are not reopened by the real executors
// (journal records pin inode numbers, see the report).
//
// Paths under an excluded directory (the checkpoint store, which has its own
// seam and matrices from #439) are not modelled.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

type hjID uint64

type hjKey struct{ dev, ino uint64 }

type hjNode struct {
	dir   bool
	names map[string]hjID
	data  string // content key; "" is an empty file
}

type hjImage map[hjID]*hjNode

type hjPoint struct {
	label   string
	v       hjImage
	dDirs   map[hjID]map[string]hjID
	dData   map[hjID]string
	success bool
}

type hjCached struct {
	size, mtime, ctime int64
	key                string
}

// errHJAbort is an injected interruption that is not an I/O error: the
// operation does not run and nothing is poisoned. It stands in for process
// death followed by an in-process replay (deferred cleanups still run).
var errHJAbort = errors.New("injected interruption")

type hjRecorder struct {
	t        testing.TB
	roots    []string
	rootIDs  []hjID
	exclude  map[string]bool
	next     hjID
	byKey    map[hjKey]hjID
	isDir    map[hjID]bool
	paths    map[hjID]string
	pins     []int
	cache    map[hjKey]hjCached
	dDirs    map[hjID]map[string]hjID
	dData    map[hjID]string
	poisoned map[hjID]bool
	last     hjImage
	ops      []durableOp
	points   []hjPoint
	// fault, when set, is consulted before (after=false) and after the
	// operation with the given index runs.
	fault func(index int, op durableOp, after bool) error
	// untracked counts barriers on directories outside the modelled roots.
	untracked int
}

// newHJRecorder treats the current live trees as fully durable.
func newHJRecorder(t testing.TB, roots []string, exclude ...string) *hjRecorder {
	r := &hjRecorder{t: t, roots: roots, exclude: map[string]bool{}, next: 1, byKey: map[hjKey]hjID{}, isDir: map[hjID]bool{}, paths: map[hjID]string{}, cache: map[hjKey]hjCached{}, poisoned: map[hjID]bool{}}
	for _, e := range exclude {
		r.exclude[filepath.Clean(e)] = true
	}
	img := r.walk()
	r.dDirs, r.dData = map[hjID]map[string]hjID{}, map[hjID]string{}
	for id, n := range img {
		if n.dir {
			r.dDirs[id] = hjCopyNames(n.names)
		} else {
			r.dData[id] = n.data
		}
	}
	return r
}

func (r *hjRecorder) close() {
	for _, fd := range r.pins {
		unix.Close(fd)
	}
	r.pins = nil
}

func hjCopyNames(m map[string]hjID) map[string]hjID {
	out := make(map[string]hjID, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
func hjCopyDirs(m map[hjID]map[string]hjID) map[hjID]map[string]hjID {
	out := make(map[hjID]map[string]hjID, len(m))
	for k, v := range m {
		out[k] = hjCopyNames(v)
	}
	return out
}
func hjCopyData(m map[hjID]string) map[hjID]string {
	out := make(map[hjID]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (r *hjRecorder) idFor(path string, st *unix.Stat_t) hjID {
	k := hjKey{uint64(st.Dev), st.Ino}
	if id, ok := r.byKey[k]; ok {
		r.paths[id] = path
		return id
	}
	id := r.next
	r.next++
	r.byKey[k] = id
	r.isDir[id] = st.Mode&unix.S_IFMT == unix.S_IFDIR
	r.paths[id] = path
	// Pin the inode so its number is never reused while the trace is live.
	if os.Getenv("SHAPEBOX_HJ_NOPIN") != "" {
		return id
	}
	if fd, e := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); e == nil {
		r.pins = append(r.pins, fd)
	}
	return id
}

// walk records the volatile trees.
func (r *hjRecorder) walk() hjImage {
	img := hjImage{}
	var visit func(path string) hjID
	visit = func(path string) hjID {
		var st unix.Stat_t
		if e := unix.Lstat(path, &st); e != nil {
			r.t.Fatalf("walk %s: %v", path, e)
		}
		id := r.idFor(path, &st)
		if img[id] != nil {
			return id // a second hard link to a file already recorded
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			n := &hjNode{dir: true, names: map[string]hjID{}}
			img[id] = n
			entries, e := hjReadDir(path)
			if e != nil {
				r.t.Fatalf("walk %s: %v", path, e)
			}
			for _, de := range entries {
				child := filepath.Join(path, de.Name())
				if r.exclude[child] {
					continue
				}
				n.names[de.Name()] = visit(child)
			}
		default:
			img[id] = &hjNode{data: r.blob(path, &st)}
		}
		return id
	}
	r.rootIDs = r.rootIDs[:0]
	for _, root := range r.roots {
		r.rootIDs = append(r.rootIDs, visit(root))
	}
	r.last = img
	return img
}

// blob keys file content. Regular files up to 1 MiB are hashed; larger ones
// (sparse disk and memory payload, which no executor rewrites) are keyed by
// size and mtime; other node types (sockets, inert device nodes, symlinks)
// are never opened.
func (r *hjRecorder) blob(path string, st *unix.Stat_t) string {
	k := hjKey{uint64(st.Dev), st.Ino}
	if c, ok := r.cache[k]; ok && c.size == st.Size && c.mtime == st.Mtim.Nano() && c.ctime == st.Ctim.Nano() {
		return c.key
	}
	var key string
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		key = fmt.Sprintf("T%o:%d", st.Mode, st.Rdev)
	case st.Size > 1<<20:
		key = fmt.Sprintf("L%d:%d", st.Size, st.Mtim.Nano())
	case st.Size == 0:
		key = ""
	default:
		raw, e := hjReadFile(path)
		if e != nil {
			r.t.Fatalf("read %s: %v", path, e)
		}
		h := sha256.Sum256(raw)
		key = fmt.Sprintf("B%d:%x", len(raw), h[:8])
	}
	r.cache[k] = hjCached{st.Size, st.Mtim.Nano(), st.Ctim.Nano(), key}
	return key
}

// The walk must not perturb the executors it observes: several identity
// checks compare complete stat records, so every read uses O_NOATIME (root
// may set it on any inode) and never updates an access time.
func hjReadDir(path string) ([]os.DirEntry, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NOATIME|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	entries, e := f.ReadDir(-1)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, e
}
func hjReadFile(path string) ([]byte, error) {
	flags := unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOATIME | unix.O_CLOEXEC
	if !strings.HasPrefix(path, "/proc/self/fd/") {
		flags |= unix.O_NOFOLLOW // a magic link to the descriptor being fsynced is followed
	}
	fd, e := unix.Open(path, flags, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	return io.ReadAll(f)
}

func (r *hjRecorder) point(label string, success bool) {
	img := r.walk()
	r.points = append(r.points, hjPoint{label: label, v: img, dDirs: hjCopyDirs(r.dDirs), dData: hjCopyData(r.dData), success: success})
}

func (r *hjRecorder) fdID(fd int) (hjID, *unix.Stat_t, bool) {
	var st unix.Stat_t
	if e := unix.Fstat(fd, &st); e != nil {
		return 0, nil, false
	}
	id, ok := r.byKey[hjKey{uint64(st.Dev), st.Ino}]
	return id, &st, ok
}

func (r *hjRecorder) hook(op durableOp) error {
	if !op.Done {
		i := len(r.ops)
		r.ops = append(r.ops, op)
		if op.Kind != "write" {
			r.point(fmt.Sprintf("before#%d %s %s", i, op.Kind, op.Label), false)
		}
		if r.fault != nil {
			if e := r.fault(i, op, false); e != nil {
				if op.Kind == "fsync" && e != errHJAbort {
					r.poison(op.FD)
				}
				return e
			}
		}
		return nil
	}
	if r.fault != nil {
		if e := r.fault(len(r.ops)-1, op, true); e != nil {
			if op.Kind == "fsync" {
				r.poison(op.FD)
			}
			return e // reported failure: the barrier, if any, vouches for nothing
		}
	}
	switch op.Kind {
	case "fsync":
		if op.Err != nil {
			r.poison(op.FD)
			return nil
		}
		id, st, ok := r.fdID(op.FD)
		if !ok {
			if st == nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 0 {
				r.untracked++
				return nil
			}
			// An O_TMPFILE inode fsynced before linkat names it: give it an
			// identity now so the data barrier survives the later link.
			id = r.next
			r.next++
			r.byKey[hjKey{uint64(st.Dev), st.Ino}] = id
			r.isDir[id] = false
		}
		if !r.poisoned[id] {
			r.dData[id] = r.blob("/proc/self/fd/"+strconv.Itoa(op.FD), st)
		}
	case "dirfsync":
		if op.Err != nil {
			return nil
		}
		id, _, ok := r.fdID(op.FD)
		n := r.last[id]
		if !ok || n == nil || !n.dir {
			r.untracked++
			return nil
		}
		r.renamePartners(id, n.names)
		r.dDirs[id] = hjCopyNames(n.names)
	case "truncate":
		if op.Err != nil {
			return nil
		}
		if id, st, ok := r.fdID(op.FD); ok && st.Size == 0 {
			delete(r.poisoned, id)
		}
	}
	return nil
}

// renamePartners applies journal semantics to a rename between two
// directories: ext4 and xfs log the removal and the addition in one
// transaction, so a directory fsync that commits one side commits the other.
// Without this a fsync of the source parent would make the payload vanish
// from both directories, a state no journalling filesystem produces. Inodes
// are only ever moved by rename between modelled directories (the reboot
// journal's linkat names an O_TMPFILE inode that has no other name).
func (r *hjRecorder) renamePartners(d hjID, names map[string]hjID) {
	old := r.dDirs[d]
	volatileAt := map[hjID][][2]any{}
	for id, n := range r.last {
		if !n.dir {
			continue
		}
		for name, x := range n.names {
			volatileAt[x] = append(volatileAt[x], [2]any{id, name})
		}
	}
	for name, x := range old {
		if names[name] == x {
			continue
		}
		// x left d: commit its arrival elsewhere.
		for _, at := range volatileAt[x] {
			d2, n2 := at[0].(hjID), at[1].(string)
			if d2 == d {
				continue
			}
			if r.dDirs[d2] == nil {
				r.dDirs[d2] = map[string]hjID{}
			}
			r.dDirs[d2][n2] = x
		}
	}
	for name, x := range names {
		if old[name] == x {
			continue
		}
		// x arrived in d: commit its departure elsewhere.
		for d2, listing := range r.dDirs {
			if d2 == d {
				continue
			}
			for n2, y := range listing {
				if y != x {
					continue
				}
				if v := r.last[d2]; v == nil || v.names[n2] != x {
					delete(listing, n2)
				}
			}
		}
	}
}

func (r *hjRecorder) poison(fd int) {
	if id, _, ok := r.fdID(fd); ok {
		r.poisoned[id] = true
	}
}

// install makes r the journal durable hook until the returned function runs.
func (r *hjRecorder) install() func() {
	if durableHook != nil {
		r.t.Fatal("durable hook already installed")
	}
	durableHook = r.hook
	return func() { durableHook = nil }
}

type hjCrash struct {
	desc string
	img  hjImage
}

// crashes enumerates the power-loss states allowed at a recorded point.
func (r *hjRecorder) crashes(p hjPoint) []hjCrash {
	type change struct {
		d        hjID
		name     string
		from, to hjID
	}
	seen := map[hjID]bool{}
	var dirs []hjID
	for id := range p.dDirs {
		if !seen[id] {
			seen[id] = true
			dirs = append(dirs, id)
		}
	}
	for id, n := range p.v {
		if n.dir && !seen[id] {
			seen[id] = true
			dirs = append(dirs, id)
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return dirs[i] < dirs[j] })
	var ch []change
	for _, d := range dirs {
		ld := p.dDirs[d]
		var lv map[string]hjID
		if n := p.v[d]; n != nil {
			lv = n.names
		}
		var names []string
		for k := range ld {
			names = append(names, k)
		}
		for k := range lv {
			if _, ok := ld[k]; !ok {
				names = append(names, k)
			}
		}
		sort.Strings(names)
		for _, name := range names {
			if a, b := ld[name], lv[name]; a != b {
				ch = append(ch, change{d: d, name: name, from: a, to: b})
			}
		}
	}
	parent := make([]int, len(ch))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			i = parent[i]
		}
		return i
	}
	// A rename within one directory, or across two directories (quarantine),
	// moves one inode atomically: group every removal of an inode with every
	// addition of the same inode.
	for i := range ch {
		for j := i + 1; j < len(ch); j++ {
			if ch[i].from != 0 && ch[i].from == ch[j].to || ch[j].from != 0 && ch[j].from == ch[i].to {
				parent[find(i)] = find(j)
			}
		}
	}
	groupOf := map[int]int{}
	var groups [][]int
	for i := range ch {
		g := find(i)
		k, ok := groupOf[g]
		if !ok {
			k = len(groups)
			groupOf[g] = k
			groups = append(groups, nil)
		}
		groups[k] = append(groups[k], i)
	}
	var masks []uint64
	all := uint64(1)<<len(groups) - 1
	if len(groups) <= 6 {
		for mask := uint64(0); mask <= all; mask++ {
			masks = append(masks, mask)
		}
	} else {
		masks = append(masks, 0, all)
		for g := range groups {
			masks = append(masks, 1<<g, all&^(1<<g))
		}
	}
	var out []hjCrash
	keys := map[string]bool{}
	for _, mask := range masks {
		listings := hjCopyDirs(p.dDirs)
		var applied []string
		for g, members := range groups {
			if mask&(1<<g) == 0 {
				continue
			}
			for _, i := range members {
				c := ch[i]
				if listings[c.d] == nil {
					listings[c.d] = map[string]hjID{}
				}
				if c.to == 0 {
					delete(listings[c.d], c.name)
				} else {
					listings[c.d][c.name] = c.to
				}
				applied = append(applied, c.name)
			}
		}
		for _, mode := range []string{"full", "torn", "lost"} {
			img := hjImage{}
			unsynced, valid := false, true
			var build func(d hjID)
			build = func(d hjID) {
				if img[d] != nil {
					valid = false // a directory cannot have two names
					return
				}
				n := &hjNode{dir: true, names: hjCopyNames(listings[d])}
				img[d] = n
				for _, c := range n.names {
					if r.isDir[c] {
						build(c)
						continue
					}
					if img[c] != nil {
						continue
					}
					data, synced := p.dData[c]
					if !synced {
						data = ""
						unsynced = true
						if v := p.v[c]; v != nil {
							switch mode {
							case "full":
								data = v.data
							case "torn":
								if v.data != "" {
									data = "torn:" + v.data
								}
							}
						}
					}
					img[c] = &hjNode{data: data}
				}
			}
			for _, root := range r.rootIDs {
				build(root)
			}
			if !valid {
				continue
			}
			key := hjFingerprint(img, r.rootIDs)
			if !keys[key] {
				keys[key] = true
				out = append(out, hjCrash{desc: fmt.Sprintf("%s | applied=%v data=%s", p.label, applied, mode), img: img})
			}
			if !unsynced {
				break
			}
		}
	}
	return out
}

func hjFingerprint(img hjImage, roots []hjID) string {
	var b strings.Builder
	var visit func(id hjID)
	visit = func(id hjID) {
		n := img[id]
		if n == nil {
			b.WriteString("?")
			return
		}
		if !n.dir {
			fmt.Fprintf(&b, "F%d:%s", id, n.data)
			return
		}
		names := make([]string, 0, len(n.names))
		for k := range n.names {
			names = append(names, k)
		}
		sort.Strings(names)
		fmt.Fprintf(&b, "D%d(", id)
		for _, k := range names {
			b.WriteString(k + "=")
			visit(n.names[k])
			b.WriteString(";")
		}
		b.WriteString(")")
	}
	for _, root := range roots {
		visit(root)
		b.WriteString("|")
	}
	h := sha256.Sum256([]byte(b.String()))
	return fmt.Sprintf("%x", h[:])
}

// resolve finds the node an absolute path names in img (0 when absent).
func (r *hjRecorder) resolve(img hjImage, path string) hjID {
	path = filepath.Clean(path)
	for i, root := range r.roots {
		rel, e := filepath.Rel(root, path)
		if e != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			continue
		}
		id := r.rootIDs[i]
		if rel == "." {
			return id
		}
		for _, part := range strings.Split(rel, "/") {
			n := img[id]
			if n == nil || !n.dir {
				return 0
			}
			if id = n.names[part]; id == 0 {
				return 0
			}
		}
		return id
	}
	return 0
}

// listing returns the sorted names of the directory path names in img (nil
// when absent).
func (r *hjRecorder) listing(img hjImage, path string) []string {
	id := r.resolve(img, path)
	n := img[id]
	if id == 0 || n == nil || !n.dir {
		return nil
	}
	out := make([]string, 0, len(n.names))
	for name := range n.names {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// reachable lists every node reachable from the roots in img.
func (r *hjRecorder) reachable(img hjImage) map[hjID]bool {
	out := map[hjID]bool{}
	var visit func(hjID)
	visit = func(id hjID) {
		if out[id] {
			return
		}
		out[id] = true
		if n := img[id]; n != nil && n.dir {
			for _, c := range n.names {
				visit(c)
			}
		}
	}
	for _, root := range r.rootIDs {
		visit(root)
	}
	return out
}

// hjTemporary names never carry authority: unpublished staging.
func hjTemporary(name string) bool { return strings.HasPrefix(name, ".publish-") }

// diffDurable reports the first difference between a crash state and the
// volatile image the success was reported against (unpublished staging
// ignored), or "" when they match.
func (r *hjRecorder) diffDurable(c hjCrash, v hjImage) string {
	var diff string
	var visit func(id hjID, path string)
	visit = func(id hjID, path string) {
		if diff != "" {
			return
		}
		a, b := c.img[id], v[id]
		if a == nil || b == nil {
			diff = path + ": node missing"
			return
		}
		if a.dir != b.dir {
			diff = path + ": type differs"
			return
		}
		if !a.dir {
			if a.data != b.data {
				diff = fmt.Sprintf("%s: data %q not durable (state has %q)", path, b.data, a.data)
			}
			return
		}
		names := map[string]bool{}
		for k := range a.names {
			names[k] = true
		}
		for k := range b.names {
			names[k] = true
		}
		sorted := make([]string, 0, len(names))
		for k := range names {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			if hjTemporary(k) {
				continue
			}
			x, y := a.names[k], b.names[k]
			switch {
			case x == 0:
				diff = filepath.Join(path, k) + ": name not durable"
			case y == 0:
				diff = filepath.Join(path, k) + ": removal not durable"
			case x != y:
				diff = filepath.Join(path, k) + ": refers to another inode"
			default:
				visit(x, filepath.Join(path, k))
			}
			if diff != "" {
				return
			}
		}
	}
	for i, root := range r.rootIDs {
		visit(root, r.roots[i])
	}
	return diff
}

// requireDurable checks, at the current instant, that every path is present
// with its current bytes in every power-loss state.
func (r *hjRecorder) requireDurable(label string, paths ...string) []string {
	r.point(label, false)
	p := r.points[len(r.points)-1]
	var bad []string
	for _, path := range paths {
		want := r.resolve(p.v, path)
		if want == 0 {
			bad = append(bad, fmt.Sprintf("%s: %s absent from the live tree", label, path))
			continue
		}
		for _, c := range r.crashes(p) {
			if got := r.resolve(c.img, path); got != want || c.img[got] == nil || c.img[got].data != p.v[want].data {
				bad = append(bad, fmt.Sprintf("%s: %s not durable in %s", label, path, c.desc))
				break
			}
		}
	}
	return bad
}
