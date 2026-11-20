//go:build linux

package checkpoint

// Crash-consistency model for the checkpoint store (M5-05).
//
// A dfRecorder is installed as durableHook. Before every non-write operation it
// records the volatile tree (what survives abrupt process death: the page cache
// and dentry cache) together with a durable model that changes only at
// successful barriers:
//
//   - a successful fsync of a file makes that inode's current bytes durable;
//   - a successful fsync of a directory makes that directory's current listing
//     durable (names and the inodes they refer to).
//
// Nothing else is durable. A failed (or injected-failure) fsync changes
// nothing, following Linux semantics where the dirty page may already have been
// dropped and a later fsync cannot vouch for it.
//
// For every recorded point the model enumerates on-disk states a power loss may
// leave: each directory's durable listing plus any subset of its unsynced name
// changes (a rename is atomic, so removal and addition of the same inode in one
// directory form one group), and unsynced file data either lost, torn in half
// or fully written. Each state is materialised as a real directory tree and the
// real store is reopened on it.
//
// Materialisation creates new inodes. Publication provenance and collection
// intents record inode numbers, so the recorder stores those records with
// logical node identities and the materialiser rewrites them with the new inode
// numbers. A real power loss preserves inode numbers, so this renumbering is a
// harness artefact, not an assumption about the store.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

type dfID uint64

type dfBlob struct {
	b      []byte // small content; records use logical inode references
	size   int64
	zero   bool // large all-zero content, materialised sparsely
	record bool // b is a provenance/collection-intent record with logical refs
}

func (b dfBlob) key() string {
	if b.zero {
		return "z" + strconv.FormatInt(b.size, 10)
	}
	h := sha256.Sum256(b.b)
	return fmt.Sprintf("b%v:%x", b.record, h[:8])
}
func (b dfBlob) half() dfBlob {
	if b.zero {
		return dfBlob{size: b.size / 2, zero: true}
	}
	return dfBlob{b: b.b[:len(b.b)/2], size: int64(len(b.b) / 2)}
}

type dfNode struct {
	dir   bool
	names map[string]dfID
	data  dfBlob
}

type dfImage map[dfID]*dfNode

type dfPoint struct {
	label   string
	v       dfImage
	dDirs   map[dfID]map[string]dfID
	dData   map[dfID]dfBlob
	success bool // the operation under test had already reported success
}

// dfModel holds logical identities shared by every recorder of one scenario.
type dfModel struct {
	next dfID
	dir  map[dfID]bool
	mode map[dfID]uint32
}

func newDFModel() *dfModel {
	return &dfModel{next: 1, dir: map[dfID]bool{}, mode: map[dfID]uint32{}}
}

type dfCached struct {
	size, mtime, ctime int64
	blob               dfBlob
}

type dfRecorder struct {
	t      testing.TB
	model  *dfModel
	path   string
	rootID dfID
	byIno  map[uint64]dfID
	seed   map[uint64]dfID // materialised inodes not yet pinned
	pins   []int
	cache  map[uint64]dfCached
	dDirs  map[dfID]map[string]dfID
	dData  map[dfID]dfBlob
	last   dfImage
	points []dfPoint
	ops    []durableOp
	// fault, when set, is consulted before (after=false) and after the
	// operation with the given index runs.
	fault func(index int, op durableOp, after bool) error
}

// newDFRecorder treats the current live tree as fully durable.
func newDFRecorder(t testing.TB, model *dfModel, path string) *dfRecorder {
	r := &dfRecorder{t: t, model: model, path: path, byIno: map[uint64]dfID{}, cache: map[uint64]dfCached{}}
	img := r.walk()
	r.dDirs, r.dData = map[dfID]map[string]dfID{}, map[dfID]dfBlob{}
	for id, n := range img {
		if n.dir {
			r.dDirs[id] = copyNames(n.names)
		} else {
			r.dData[id] = n.data
		}
	}
	return r
}

// newDFRecorderFrom continues a durable model on a tree materialised from it.
// Every materialised inode is pinned by the initial walk, exactly like an
// inode first seen by a live walk: the step may unlink a materialised file,
// and a filesystem that recycles inode numbers (ext4, XFS, overlayfs on
// either) may hand that number to the next file the step creates, which would
// otherwise be mistaken for the unlinked node and inherit its durable data.
func newDFRecorderFrom(t testing.TB, model *dfModel, path string, inodes map[dfID]uint64, dDirs map[dfID]map[string]dfID, dData map[dfID]dfBlob) *dfRecorder {
	r := &dfRecorder{t: t, model: model, path: path, byIno: map[uint64]dfID{}, seed: map[uint64]dfID{}, cache: map[uint64]dfCached{}}
	for id, ino := range inodes {
		r.seed[ino] = id
	}
	r.walk()
	if len(r.seed) != 0 {
		r.close()
		t.Fatalf("%d materialised inodes were not reached and pinned by the initial walk", len(r.seed))
	}
	r.dDirs, r.dData = copyDirs(dDirs), copyData(dData)
	return r
}

func (r *dfRecorder) close() {
	for _, fd := range r.pins {
		unix.Close(fd)
	}
	r.pins = nil
}

func copyNames(m map[string]dfID) map[string]dfID {
	out := make(map[string]dfID, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
func copyDirs(m map[dfID]map[string]dfID) map[dfID]map[string]dfID {
	out := make(map[dfID]map[string]dfID, len(m))
	for k, v := range m {
		out[k] = copyNames(v)
	}
	return out
}
func copyData(m map[dfID]dfBlob) map[dfID]dfBlob {
	out := make(map[dfID]dfBlob, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (r *dfRecorder) idFor(path string, st *unix.Stat_t) dfID {
	if id, ok := r.byIno[st.Ino]; ok {
		return id
	}
	id, seeded := r.seed[st.Ino]
	if seeded {
		delete(r.seed, st.Ino)
	} else {
		id = r.model.next
		r.model.next++
		r.model.dir[id] = st.Mode&unix.S_IFMT == unix.S_IFDIR
		r.model.mode[id] = st.Mode & 07777
	}
	r.byIno[st.Ino] = id
	// Pin the inode so its number is never reused while the trace is live.
	fd, e := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		r.t.Fatalf("pin %s: %v", path, e)
	}
	var pinned unix.Stat_t
	if e = unix.Fstat(fd, &pinned); e != nil || pinned.Ino != st.Ino || pinned.Dev != st.Dev {
		unix.Close(fd)
		r.t.Fatalf("pin %s: inode changed while pinning: %v", path, e)
	}
	r.pins = append(r.pins, fd)
	return id
}

// walk records the volatile tree: the store root and its directories.
func (r *dfRecorder) walk() dfImage {
	img := dfImage{}
	type entry struct {
		path string
		st   unix.Stat_t
		id   dfID
	}
	var files []entry
	var visit func(path string) dfID
	visit = func(path string) dfID {
		var st unix.Stat_t
		if e := unix.Lstat(path, &st); e != nil {
			r.t.Fatalf("walk %s: %v", path, e)
		}
		id := r.idFor(path, &st)
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			n := &dfNode{dir: true, names: map[string]dfID{}}
			img[id] = n
			entries, e := os.ReadDir(path)
			if e != nil {
				r.t.Fatalf("walk %s: %v", path, e)
			}
			for _, de := range entries {
				n.names[de.Name()] = visit(filepath.Join(path, de.Name()))
			}
		case unix.S_IFREG:
			files = append(files, entry{path, st, id})
		default:
			r.t.Fatalf("walk %s: unexpected file type %o", path, st.Mode)
		}
		return id
	}
	r.rootID = visit(r.path)
	// Records are converted only after every node in the tree has an identity.
	for _, f := range files {
		if img[f.id] == nil {
			img[f.id] = &dfNode{data: r.blob(f.path, &f.st)}
		}
	}
	r.last = img
	return img
}

func (r *dfRecorder) blob(path string, st *unix.Stat_t) dfBlob {
	c, ok := r.cache[st.Ino]
	if ok && c.size == st.Size && c.mtime == st.Mtim.Nano() && c.ctime == st.Ctim.Nano() {
		return c.blob
	}
	var b dfBlob
	if st.Size > 1<<20 && st.Blocks == 0 {
		b = dfBlob{size: st.Size, zero: true} // fully sparse
	} else if st.Size > 1<<20 {
		f, e := os.Open(path)
		if e != nil {
			r.t.Fatal(e)
		}
		buf := make([]byte, 1<<20)
		var n int64
		for {
			k, e := f.Read(buf)
			for _, x := range buf[:k] {
				if x != 0 {
					f.Close()
					r.t.Fatalf("large non-zero file %s is outside the model", path)
				}
			}
			n += int64(k)
			if e == io.EOF {
				break
			}
			if e != nil {
				f.Close()
				r.t.Fatal(e)
			}
		}
		f.Close()
		b = dfBlob{size: n, zero: true}
	} else {
		raw, e := os.ReadFile(path)
		if e != nil {
			r.t.Fatal(e)
		}
		b = dfBlob{b: raw, size: int64(len(raw))}
		if out, ok := dfRewriteRefs(raw, func(_, ino uint64) (uint64, uint64) {
			if id, ok := r.byIno[ino]; ok {
				return 0, uint64(id)
			}
			return 0, 1<<62 | ino
		}); ok {
			b = dfBlob{b: out, size: int64(len(out)), record: true}
		}
	}
	r.cache[st.Ino] = dfCached{st.Size, st.Mtim.Nano(), st.Ctim.Nano(), b}
	return b
}

func dfCanonical(b []byte, v any) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return false
	}
	want, e := json.Marshal(v)
	return e == nil && bytes.Equal(b, append(want, '\n'))
}

// dfRewriteRefs maps inode references inside provenance and the ordinary,
// transition and ordinary-terminal collection intents.
func dfRewriteRefs(b []byte, f func(dev, ino uint64) (uint64, uint64)) ([]byte, bool) {
	fix := func(c *collectionInode) { c.Device, c.Inode = f(c.Device, c.Inode) }
	var in collectionIntent
	if dfCanonical(b, &in) && in.Directory.Inode != 0 {
		fix(&in.Directory)
		for i := range in.Files {
			fix(&in.Files[i])
		}
		out, _ := json.Marshal(in)
		return append(out, '\n'), true
	}
	var tin transitionCollectionIntent
	if dfCanonical(b, &tin) && tin.Directory.Inode != 0 {
		fix(&tin.Directory)
		for i := range tin.Files {
			fix(&tin.Files[i])
		}
		out, _ := json.Marshal(tin)
		return append(out, '\n'), true
	}
	var oin ordinaryTerminalCollectionIntent
	if dfCanonical(b, &oin) && oin.Directory.Inode != 0 {
		fix(&oin.Directory)
		for i := range oin.Files {
			fix(&oin.Files[i])
		}
		out, _ := json.Marshal(oin)
		return append(out, '\n'), true
	}
	var p publicationProvenance
	if dfCanonical(b, &p) && p.Directory.Inode != 0 {
		fix(&p.Directory)
		for i := range p.Files {
			fix(&p.Files[i])
		}
		out, _ := json.Marshal(p)
		return append(out, '\n'), true
	}
	return b, false
}

func (r *dfRecorder) point(label string, success bool) {
	img := r.walk()
	r.points = append(r.points, dfPoint{label: label, v: img, dDirs: copyDirs(r.dDirs), dData: copyData(r.dData), success: success})
}

func (r *dfRecorder) hook(op durableOp) error {
	if !op.Done {
		i := len(r.ops)
		r.ops = append(r.ops, op)
		if op.Kind != "write" {
			r.point(fmt.Sprintf("before#%d %s %s", i, op.Kind, op.Label), false)
		}
		if r.fault != nil {
			return r.fault(i, op, false)
		}
		return nil
	}
	if r.fault != nil {
		if e := r.fault(len(r.ops)-1, op, true); e != nil {
			return e // reported failure: the barrier, if any, vouches for nothing
		}
	}
	if op.Err != nil || (op.Kind != "fsync" && op.Kind != "dirfsync") {
		return nil
	}
	var st unix.Stat_t
	if e := unix.Fstat(op.FD, &st); e != nil {
		r.t.Fatal(e)
	}
	if op.Kind == "fsync" {
		id, ok := r.byIno[st.Ino]
		if !ok {
			r.t.Fatalf("fsync of unknown inode at %s", op.Label)
		}
		r.dData[id] = r.blob("/proc/self/fd/"+strconv.Itoa(op.FD), &st)
		return nil
	}
	id, ok := r.byIno[st.Ino]
	n := r.last[id]
	if !ok || n == nil || !n.dir {
		r.t.Fatalf("directory fsync of untracked directory at %s", op.Label)
	}
	r.dDirs[id] = copyNames(n.names)
	return nil
}

// install makes r the store's durable hook until the returned function runs.
func (r *dfRecorder) install() func() {
	if durableHook != nil {
		r.t.Fatal("durable hook already installed")
	}
	durableHook = r.hook
	return func() { durableHook = nil }
}

type dfCrash struct {
	desc    string
	img     dfImage
	root    dfID
	success bool
	key     string
}

// crashes enumerates the power-loss states allowed at a recorded point.
func (m *dfModel) crashes(p dfPoint, root dfID, exhaustive bool) []dfCrash {
	type change struct {
		d          dfID
		name       string
		from, to   dfID
		groupIndex int
	}
	var dirs []dfID
	seen := map[dfID]bool{}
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
		var lv map[string]dfID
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
	for i := range ch {
		for j := i + 1; j < len(ch); j++ {
			if ch[i].d == ch[j].d && (ch[i].from != 0 && ch[i].from == ch[j].to || ch[j].from != 0 && ch[j].from == ch[i].to) {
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
	if exhaustive && len(groups) <= 6 {
		for mask := uint64(0); mask <= all; mask++ {
			masks = append(masks, mask)
		}
	} else {
		masks = append(masks, 0, all)
		for g := range groups {
			masks = append(masks, 1<<g, all&^(1<<g))
		}
	}
	var out []dfCrash
	keys := map[string]bool{}
	for _, mask := range masks {
		listings := copyDirs(p.dDirs)
		var applied []string
		for g, members := range groups {
			if mask&(1<<g) == 0 {
				continue
			}
			for _, i := range members {
				c := ch[i]
				if listings[c.d] == nil {
					listings[c.d] = map[string]dfID{}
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
			img := dfImage{}
			unsynced := false
			valid := true
			var build func(d dfID)
			build = func(d dfID) {
				if img[d] != nil {
					valid = false // a directory cannot have two names
					return
				}
				n := &dfNode{dir: true, names: copyNames(listings[d])}
				img[d] = n
				for _, c := range n.names {
					if m.dir[c] {
						build(c)
						continue
					}
					if img[c] != nil {
						continue
					}
					data, durable := p.dData[c]
					if !durable {
						unsynced = true
						data = dfBlob{}
						if v := p.v[c]; v != nil {
							switch mode {
							case "full":
								data = v.data
							case "torn":
								data = v.data.half()
							}
						}
					}
					img[c] = &dfNode{data: data}
				}
			}
			build(root)
			if !valid {
				continue
			}
			key := dfFingerprint(img, root)
			if !keys[key] {
				keys[key] = true
				out = append(out, dfCrash{desc: fmt.Sprintf("%s | applied=%v data=%s", p.label, applied, mode), img: img, root: root, success: p.success, key: key})
			}
			if !unsynced {
				break
			}
		}
	}
	return out
}

func dfFingerprint(img dfImage, root dfID) string {
	var b strings.Builder
	var visit func(id dfID)
	visit = func(id dfID) {
		n := img[id]
		if !n.dir {
			fmt.Fprintf(&b, "F%d:%s", id, n.data.key())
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
	visit(root)
	h := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(h[:])
}

// materialize writes img as a real tree at path (an existing empty 0700
// directory) and returns the inode of every logical node.
func (m *dfModel) materialize(img dfImage, root dfID, path string) (map[dfID]uint64, error) {
	created := map[dfID]string{}
	var records []dfID
	var build func(id dfID, p string) error
	build = func(id dfID, p string) error {
		n := img[id]
		if n.dir {
			if p != path {
				if e := os.Mkdir(p, 0700); e != nil {
					return e
				}
			}
			if e := os.Chmod(p, os.FileMode(m.mode[id])); e != nil {
				return e
			}
			created[id] = p
			names := make([]string, 0, len(n.names))
			for k := range n.names {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				if e := build(n.names[k], filepath.Join(p, k)); e != nil {
					return e
				}
			}
			return nil
		}
		if first, ok := created[id]; ok {
			return os.Link(first, p)
		}
		f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		if n.data.zero {
			e = f.Truncate(n.data.size)
		} else {
			_, e = f.Write(n.data.b)
		}
		if ce := f.Close(); e == nil {
			e = ce
		}
		if e == nil {
			e = os.Chmod(p, os.FileMode(m.mode[id]))
		}
		created[id] = p
		if n.data.record {
			records = append(records, id)
		}
		return e
	}
	if e := build(root, path); e != nil {
		return nil, e
	}
	inodes := map[dfID]uint64{}
	var dev uint64
	for id, p := range created {
		var st unix.Stat_t
		if e := unix.Lstat(p, &st); e != nil {
			return nil, e
		}
		inodes[id] = st.Ino
		dev = uint64(st.Dev)
	}
	for _, id := range records {
		out, ok := dfRewriteRefs(img[id].data.b, func(_, ino uint64) (uint64, uint64) {
			if real, ok := inodes[dfID(ino)]; ok {
				return dev, real
			}
			return dev, 1<<61 | ino
		})
		if !ok {
			return nil, fmt.Errorf("record %d no longer decodes", id)
		}
		f, e := os.OpenFile(created[id], os.O_WRONLY|os.O_TRUNC, 0)
		if e != nil {
			return nil, e
		}
		_, e = f.Write(out)
		if ce := f.Close(); e == nil {
			e = ce
		}
		if e != nil {
			return nil, e
		}
	}
	return inodes, nil
}
