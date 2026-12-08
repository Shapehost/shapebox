//go:build linux

// The filesystem primitives below are internal/m3purge's (fs_linux.go at
// PURGE_SHA d92b38ad's merge 0b1efdbf), copied so that the run M3 tool's
// source stays as reviewed and pinned. Changes: the anchor set is the bound
// teardown's, the stat-only walk of the retained anchors is new, and
// Production takes the teardown.
package m5purge

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/m3teardown"
)

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func canonical(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// inventoryDigest is the teardown's archived-entry binding:
// digest(canonical(inventory)) (internal/m3teardown apply.go stepArchive).
func inventoryDigest(inv Inventory) string { return digest(canonical(inv)) }

func (e *Env) path(logical string) string {
	if e.Root == "/" {
		return logical
	}
	return filepath.Join(e.Root, logical)
}

// noSymlinkAncestors refuses any symlink or non-directory between / and
// logical (exclusive).
func (e *Env) noSymlinkAncestors(logical string) error {
	if !filepath.IsAbs(logical) || filepath.Clean(logical) != logical {
		return fmt.Errorf("refusing unclean path %q", logical)
	}
	for p := filepath.Dir(logical); ; p = filepath.Dir(p) {
		s, err := os.Lstat(e.path(p))
		if err != nil {
			return err
		}
		if s.Mode()&os.ModeSymlink != 0 || !s.IsDir() {
			return fmt.Errorf("refusing symlink or non-directory ancestor %s", p)
		}
		if p == "/" {
			return nil
		}
	}
}

// statRecord is the teardown's Record for one inode, without hashing:
// special mode bits, special files and hardlinked files are refused exactly
// as the teardown's inventory refused them.
func statRecord(st *unix.Stat_t, name string) (Record, error) {
	r := Record{Device: uint64(st.Dev), Inode: st.Ino, UID: st.Uid, GID: st.Gid, Mode: st.Mode & 0o777}
	if st.Mode&(unix.S_ISUID|unix.S_ISGID|unix.S_ISVTX) != 0 {
		return r, fmt.Errorf("refusing special mode bits on %s", name)
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		r.Kind = "dir"
	case unix.S_IFREG:
		r.Kind = "file"
		if st.Nlink != 1 {
			return r, fmt.Errorf("refusing hardlinked file %s (%d links)", name, st.Nlink)
		}
		r.Size = st.Size
	case unix.S_IFLNK:
		r.Kind = "symlink"
	default:
		return r, fmt.Errorf("refusing special file %s", name)
	}
	return r, nil
}

func lstat(p string) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Lstat(p, &st)
	return st, err
}

// hashFD hashes one open regular file and refuses a change while reading.
func hashFD(f *os.File, want Record, name string) (string, unix.Stat_t, error) {
	var before, after unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &before); err != nil {
		return "", before, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG || uint64(before.Dev) != want.Device || before.Ino != want.Inode {
		return "", before, fmt.Errorf("file replaced while hashing %s", name)
	}
	if before.Size > maxFileBytes {
		return "", before, fmt.Errorf("file exceeds bound %s", name)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return "", before, err
	}
	if err = unix.Fstat(int(f.Fd()), &after); err != nil {
		return "", before, err
	}
	if n != before.Size || after.Size != before.Size || after.Mtim != before.Mtim || after.Ctim != before.Ctim {
		return "", before, fmt.Errorf("file changed while hashing %s", name)
	}
	return hex.EncodeToString(h.Sum(nil)), after, nil
}

func openNoFollow(p string) (*os.File, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), p), nil
}

func openDirNoFollow(p string) (*os.File, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), p), nil
}

func readNames(dir string) ([]string, error) {
	f, err := openDirNoFollow(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	sort.Strings(names)
	return names, err
}

// record is the teardown Record of one path, hashing regular files through
// one descriptor opened without following links. A symlink is accepted only
// where root is true (the archived enablement link is a tree root).
func (e *Env) record(logical string, root bool) (Record, error) {
	st, err := lstat(e.path(logical))
	if err != nil {
		return Record{}, err
	}
	r, err := statRecord(&st, logical)
	if err != nil {
		return r, err
	}
	switch r.Kind {
	case "file":
		f, err := openNoFollow(e.path(logical))
		if err != nil {
			return r, err
		}
		defer f.Close()
		if r.SHA256, _, err = hashFD(f, r, logical); err != nil {
			return r, err
		}
	case "symlink":
		if !root {
			return r, fmt.Errorf("refusing symlink %s", logical)
		}
		if r.Target, err = os.Readlink(e.path(logical)); err != nil {
			return r, err
		}
	}
	return r, nil
}

// inventory walks one tree exactly as the teardown's inventory did (same
// Record per path, "." for the root), without following links and refusing
// nested filesystems, hardlinks, special files and symlinks below the root.
// For an anchor, a symlink is also accepted at the archived enablement
// link's name (a direct child: the root of the teardown's link entry).
func (e *Env) inventory(logical string) (Inventory, error) {
	links := map[string]bool{}
	if e.isAnchor(logical) {
		links = anchorLinkNames()
	}
	if err := e.noSymlinkAncestors(logical); err != nil {
		return nil, err
	}
	root, err := e.record(logical, true)
	if err != nil {
		return nil, err
	}
	out := Inventory{".": root}
	if root.Kind != "dir" {
		return out, nil
	}
	var walk func(rel string) error
	walk = func(rel string) error {
		names, err := readNames(e.path(filepath.Join(logical, rel)))
		if err != nil {
			return err
		}
		for _, n := range names {
			child := filepath.ToSlash(filepath.Join(rel, n))
			if len(out) >= maxInventory {
				return errors.New("inventory exceeds bound")
			}
			r, err := e.record(filepath.Join(logical, child), links[child])
			if err != nil {
				return err
			}
			if r.Device != root.Device {
				return fmt.Errorf("refusing nested filesystem at %s", filepath.Join(logical, child))
			}
			out[child] = r
			if r.Kind == "dir" {
				if err = walk(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err = walk(""); err != nil {
		return nil, err
	}
	return out, nil
}

// readRecordFile reads a bounded, root-owned, single-link regular file with
// an exact mode, and returns its bytes and record. The bytes are the ones
// hashed (one descriptor).
func (e *Env) readRecordFile(logical string, mode uint32, bound int64) ([]byte, Record, error) {
	if err := e.noSymlinkAncestors(logical); err != nil {
		return nil, Record{}, err
	}
	f, err := openNoFollow(e.path(logical))
	if err != nil {
		return nil, Record{}, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, Record{}, err
	}
	r, err := statRecord(&st, logical)
	if err != nil {
		return nil, r, err
	}
	if r.Kind != "file" || r.UID != e.RootUID || r.GID != e.RootGID || r.Mode != mode || r.Size > bound {
		return nil, r, fmt.Errorf("unprotected or oversized record %s (%s %d:%d %o %d bytes)", logical, r.Kind, r.UID, r.GID, r.Mode, r.Size)
	}
	b, err := io.ReadAll(io.LimitReader(f, bound+1))
	if err != nil {
		return nil, r, err
	}
	var after unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &after); err != nil || int64(len(b)) != st.Size || after.Size != st.Size || after.Mtim != st.Mtim {
		return nil, r, fmt.Errorf("record changed while reading %s", logical)
	}
	r.SHA256 = digest(b)
	return b, r, nil
}

func decodeStrict(b []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

func syncDir(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}

// writeNew durably creates a private record and refuses to replace anything:
// the file is written and fsynced, then its directory is fsynced.
func (e *Env) writeNew(logical string, v any) error {
	raw := append(canonical(v), '\n')
	f, err := os.OpenFile(e.path(logical), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return syncDir(e.path(filepath.Dir(logical)))
}

func exists(p string) (bool, error) {
	_, err := os.Lstat(p)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

// ---------- production host adapters ----------

func fsType(path string) (int64, error) {
	var s unix.Statfs_t
	if err := unix.Statfs(path, &s); err != nil {
		return 0, err
	}
	return int64(s.Type), nil
}

// mountPoints lists every mount point of this mount namespace
// (/proc/self/mountinfo field 5, octal escapes decoded).
func mountPoints() ([]string, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			return nil, errors.New("malformed mountinfo")
		}
		out = append(out, unescapeMount(fields[4]))
	}
	return out, sc.Err()
}

func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// openHolders returns the processes that hold the inode open through a file
// descriptor or a memory mapping. A file whose last name is unlinked while
// it is open keeps its blocks until the last holder closes it.
func openHolders(dev, ino uint64) ([]int, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var out []int
	for _, d := range ents {
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid <= 0 {
			continue
		}
		base := "/proc/" + d.Name()
		held := false
		fds, err := os.ReadDir(base + "/fd")
		if err == nil {
			for _, fd := range fds {
				var st unix.Stat_t
				if unix.Stat(base+"/fd/"+fd.Name(), &st) == nil && uint64(st.Dev) == dev && st.Ino == ino {
					held = true
					break
				}
			}
		}
		if !held {
			held, _ = mapsHold(base+"/maps", dev, ino)
		}
		if held {
			out = append(out, pid)
		}
	}
	return out, nil
}

func mapsHold(path string, dev, ino uint64) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	want := strconv.FormatUint(ino, 10)
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[4] != want {
			continue
		}
		mm := strings.SplitN(f[3], ":", 2)
		if len(mm) != 2 {
			continue
		}
		maj, e1 := strconv.ParseUint(mm[0], 16, 32)
		min, e2 := strconv.ParseUint(mm[1], 16, 32)
		if e1 == nil && e2 == nil && unix.Mkdev(uint32(maj), uint32(min)) == dev {
			return true, nil
		}
	}
	return false, nil
}

func hostIdentity() (Identity, error) {
	read := func(p string) (string, error) {
		b, err := os.ReadFile(p)
		return strings.ToLower(strings.TrimSpace(string(b))), err
	}
	var id Identity
	var err error
	if id.Hostname, err = read("/proc/sys/kernel/hostname"); err != nil {
		return id, err
	}
	if id.ProductUUID, err = read("/sys/class/dmi/id/product_uuid"); err != nil {
		return id, err
	}
	id.BootID, err = read("/proc/sys/kernel/random/boot_id")
	return id, err
}

// Production binds the purge to the real root filesystem and host.
func Production(t *Teardown) *Env {
	return &Env{Teardown: t, Root: "/", Identity: hostIdentity, FSType: fsType, Mounts: mountPoints, Holders: openHolders}
}

func (e *Env) isAnchor(p string) bool { return contains(AnchorsOf(e.Teardown.Archive()), p) }

// anchorLinkNames is the archive name of every allowlisted link entry.
func anchorLinkNames() map[string]bool {
	out := map[string]bool{}
	for _, s := range m3teardown.Allowlist() {
		if s.Link {
			out[filepath.Base(s.Target)] = true
		}
	}
	return out
}

func statOf(st *unix.Stat_t) StatRecord {
	return StatRecord{Mode: st.Mode, Dev: uint64(st.Dev), Ino: st.Ino, Nlink: uint64(st.Nlink), UID: st.Uid, GID: st.Gid, Size: st.Size,
		Mtime: st.Mtim.Nano(), Ctime: st.Ctim.Nano()}
}

// statInventory is a stat-only walk of a retained anchor: every path's
// lstat identity (ctime included), without reading any content, following
// no link and not descending into another filesystem (a mount there is
// refused by checkMounts).
func (e *Env) statInventory(logical string) (map[string]StatRecord, error) {
	if err := e.noSymlinkAncestors(logical); err != nil {
		return nil, err
	}
	root, err := lstat(e.path(logical))
	if err != nil {
		return nil, err
	}
	out := map[string]StatRecord{".": statOf(&root)}
	if root.Mode&unix.S_IFMT != unix.S_IFDIR {
		return out, nil
	}
	var walk func(rel string) error
	walk = func(rel string) error {
		names, err := readNames(e.path(filepath.Join(logical, rel)))
		if err != nil {
			return err
		}
		for _, n := range names {
			child := filepath.ToSlash(filepath.Join(rel, n))
			if len(out) >= maxRetainedInventory {
				return errors.New("retained anchor inventory exceeds bound")
			}
			st, err := lstat(e.path(filepath.Join(logical, child)))
			if err != nil {
				return err
			}
			out[child] = statOf(&st)
			if st.Mode&unix.S_IFMT == unix.S_IFDIR && uint64(st.Dev) == uint64(root.Dev) {
				if err = walk(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err = walk(""); err != nil {
		return nil, err
	}
	return out, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
