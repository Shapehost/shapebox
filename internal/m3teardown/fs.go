package m3teardown

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Record is the identity of one inode. Directories carry no hash or mtime so
// that only real content or ownership changes are observed.
type Record struct {
	Kind   string `json:"kind"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Target string `json:"target,omitempty"`
}

// Inventory maps a slash-separated path relative to the entry root (or ".")
// to its record.
type Inventory map[string]Record

type ownerPolicy struct {
	uids, gids map[uint32]bool
	runtime    bool
	any        bool
}

func runtimeID(id uint32) bool { return id >= RuntimeUIDBase && id < RuntimeUIDBase+RuntimeUIDCount }

func (p ownerPolicy) allowed(r Record) bool {
	if p.any {
		return true
	}
	rt := func(id uint32) bool { return p.runtime && runtimeID(id) }
	return (p.uids[r.UID] || rt(r.UID)) && (p.gids[r.GID] || rt(r.GID))
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func canonical(v any) []byte {
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}

// noSymlinkAncestors refuses any symlink component between root and path.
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

func (e *Env) stat(logical string) (Record, os.FileInfo, error) {
	s, err := os.Lstat(e.path(logical))
	if err != nil {
		return Record{}, nil, err
	}
	id, err := identity(s)
	if err != nil {
		return Record{}, nil, err
	}
	r := Record{Device: id.dev, Inode: id.ino, UID: id.uid, GID: id.gid, Mode: uint32(s.Mode().Perm())}
	if s.Mode()&os.ModeSetuid != 0 || s.Mode()&os.ModeSetgid != 0 || s.Mode()&os.ModeSticky != 0 {
		return r, s, fmt.Errorf("refusing special mode bits on %s", logical)
	}
	switch {
	case s.Mode().IsDir():
		r.Kind = "dir"
	case s.Mode().IsRegular():
		r.Kind = "file"
		if id.nlink != 1 {
			return r, s, fmt.Errorf("refusing hardlinked file %s", logical)
		}
		r.Size = s.Size()
	case s.Mode()&os.ModeSymlink != 0:
		r.Kind = "symlink"
	default:
		return r, s, fmt.Errorf("refusing special file %s", logical)
	}
	return r, s, nil
}

// hashFile hashes through one descriptor and refuses replacement or growth.
func (e *Env) hashFile(logical string, want Record) (string, error) {
	f, err := openNoFollow(e.path(logical))
	if err != nil {
		return "", err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return "", err
	}
	id, err := identity(before)
	if err != nil || id.dev != want.Device || id.ino != want.Inode || !before.Mode().IsRegular() {
		return "", fmt.Errorf("file replaced while hashing %s", logical)
	}
	if before.Size() > maxFileBytes {
		return "", fmt.Errorf("file exceeds bound %s", logical)
	}
	h := sha256.New()
	if _, err = io.Copy(h, io.LimitReader(f, maxFileBytes+1)); err != nil {
		return "", err
	}
	after, err := f.Stat()
	if err != nil || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return "", fmt.Errorf("file changed while hashing %s", logical)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (e *Env) record(logical string, policy ownerPolicy, allowLink bool) (Record, error) {
	r, _, err := e.stat(logical)
	if err != nil {
		return r, err
	}
	if !policy.allowed(r) {
		return r, fmt.Errorf("refusing foreign owner %d:%d on %s", r.UID, r.GID, logical)
	}
	switch r.Kind {
	case "file":
		if r.SHA256, err = e.hashFile(logical, r); err != nil {
			return r, err
		}
	case "symlink":
		if !allowLink {
			return r, fmt.Errorf("refusing symlink %s", logical)
		}
		if r.Target, err = os.Readlink(e.path(logical)); err != nil {
			return r, err
		}
	}
	return r, nil
}

// SpecialFile is a non-regular inode that an inventory admitted by an
// explicit path rule (inventoryWith): its identity and metadata, never
// content. Only the abandon mode admits any (abandonAdmit).
type SpecialFile struct {
	// Path is relative to the inventory root.
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Mode   uint32 `json:"mode"`
	Links  uint64 `json:"links"`
	Size   int64  `json:"size"`
	Major  uint32 `json:"device_major"`
	Minor  uint32 `json:"device_minor"`
}

// Special file kinds an inventory can admit.
const (
	kindSocket     = "unix_socket"
	kindCharDevice = "char_device"
)

// statSpecial reports a Unix socket or character device at logical (ok
// false for every other type, which record judges as before).
func (e *Env) statSpecial(logical, rel string) (SpecialFile, bool, error) {
	s, err := os.Lstat(e.path(logical))
	if err != nil {
		return SpecialFile{}, false, err
	}
	kind := ""
	switch {
	case s.Mode()&os.ModeSocket != 0:
		kind = kindSocket
	case s.Mode()&os.ModeCharDevice != 0 && s.Mode()&os.ModeDevice != 0:
		kind = kindCharDevice
	default:
		return SpecialFile{}, false, nil
	}
	if s.Mode()&os.ModeSetuid != 0 || s.Mode()&os.ModeSetgid != 0 || s.Mode()&os.ModeSticky != 0 {
		return SpecialFile{}, false, fmt.Errorf("refusing special mode bits on %s", logical)
	}
	id, err := identity(s)
	if err != nil {
		return SpecialFile{}, false, err
	}
	out := SpecialFile{Path: rel, Kind: kind, Device: id.dev, Inode: id.ino, UID: id.uid, GID: id.gid, Mode: uint32(s.Mode().Perm()), Links: id.nlink, Size: s.Size()}
	if kind == kindCharDevice {
		out.Major, out.Minor = deviceNumbers(id.rdev)
	}
	return out, true, nil
}

// inventory walks one tree without following links and refuses symlinks
// (other than an allowlisted enablement link root),
// hardlinks, special files, foreign owners and cross-device children.
func (e *Env) inventory(logical string, policy ownerPolicy, link bool) (Inventory, error) {
	inv, _, err := e.inventoryWith(logical, policy, link, nil)
	return inv, err
}

// inventoryWith is inventory that also admits a Unix socket or character
// device at a path admit names (relative to the root), returned beside the
// inventory instead of in it; every other special file, and one at any other
// path, still refuses. A nil admit is exactly inventory.
func (e *Env) inventoryWith(logical string, policy ownerPolicy, link bool, admit func(rel string) bool) (Inventory, []SpecialFile, error) {
	if err := e.noSymlinkAncestors(logical); err != nil {
		return nil, nil, err
	}
	root, err := e.record(logical, policy, link)
	if err != nil {
		return nil, nil, err
	}
	if link && root.Kind != "symlink" {
		return nil, nil, fmt.Errorf("expected enablement symlink at %s", logical)
	}
	out := Inventory{".": root}
	if root.Kind != "dir" {
		return out, nil, nil
	}
	var specials []SpecialFile
	var walk func(rel string) error
	walk = func(rel string) error {
		dir := filepath.Join(logical, rel)
		names, err := readNames(e.path(dir))
		if err != nil {
			return err
		}
		for _, n := range names {
			child := filepath.ToSlash(filepath.Join(rel, n))
			if len(out)+len(specials) >= maxInventory {
				return errors.New("inventory exceeds bound")
			}
			if admit != nil && admit(child) {
				sp, ok, err := e.statSpecial(filepath.Join(logical, child), child)
				if err != nil {
					return err
				}
				if ok {
					if sp.Device != root.Device {
						return fmt.Errorf("refusing nested filesystem at %s", filepath.Join(logical, child))
					}
					specials = append(specials, sp)
					continue
				}
			}
			r, err := e.record(filepath.Join(logical, child), policy, false)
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
		return nil, nil, err
	}
	return out, specials, nil
}

// readNames lists a directory opened without following a final symlink, so a
// directory swapped for a link after its Lstat is refused instead of listed.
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

// listing records direct children identities only (no hashes).
func (e *Env) listing(logical string) (map[string]Record, error) {
	if err := e.noSymlinkAncestors(logical); err != nil {
		return nil, err
	}
	names, err := readNames(e.path(logical))
	if err != nil {
		return nil, err
	}
	out := map[string]Record{}
	for _, n := range names {
		s, err := os.Lstat(e.path(filepath.Join(logical, n)))
		if err != nil {
			return nil, err
		}
		id, err := identity(s)
		if err != nil {
			return nil, err
		}
		kind := "other"
		switch {
		case s.IsDir():
			kind = "dir"
		case s.Mode().IsRegular():
			kind = "file"
		case s.Mode()&os.ModeSymlink != 0:
			kind = "symlink"
		}
		out[n] = Record{Kind: kind, Device: id.dev, Inode: id.ino, UID: id.uid, GID: id.gid, Mode: uint32(s.Mode().Perm())}
	}
	return out, nil
}

// readPrivate reads a root-owned 0600 single-link JSON file.
func (e *Env) readPrivate(logical string, out any) error {
	r, err := e.record(logical, e.rootOnly(), false)
	if err != nil {
		return err
	}
	if r.Kind != "file" || r.UID != e.RootUID || r.Mode != 0o600 || r.Size > maxPrivateJSON {
		return fmt.Errorf("unprotected teardown record %s", logical)
	}
	b, err := os.ReadFile(e.path(logical))
	if err != nil {
		return err
	}
	if digest(b) != r.SHA256 {
		return fmt.Errorf("teardown record changed while reading %s", logical)
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	return d.Decode(out)
}

// writeNew durably creates a private file and refuses to replace anything.
func (e *Env) writeNew(logical string, v any) error {
	raw := append(canonical(v), '\n')
	f, err := os.OpenFile(e.path(logical), os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollowFlag, 0o600)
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

// writeOrMatch is idempotent: an existing record must be byte-equal.
func (e *Env) writeOrMatch(logical string, v any) error {
	if _, err := os.Lstat(e.path(logical)); err == nil {
		r, err := e.record(logical, e.rootOnly(), false)
		if err != nil {
			return err
		}
		if r.UID != e.RootUID || r.Mode != 0o600 || r.SHA256 != digest(append(canonical(v), '\n')) {
			return fmt.Errorf("existing journal record differs: %s", logical)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	return e.writeNew(logical, v)
}

func exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}
