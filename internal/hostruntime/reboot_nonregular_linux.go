//go:build linux

package hostruntime

import (
	"fmt"
	"golang.org/x/sys/unix"
	"path"
	"sort"
	"strings"
)

type recoverySpecial struct {
	stat   unix.Stat_t
	object RecoverySpecialObject
	used   bool
}

func (s *recoveryInventorySnapshot) captureSpecial(name string, st unix.Stat_t, device uint64) error {
	if st.Dev != device || st.Nlink != 1 || st.Size != 0 {
		return &RecoveryInventoryRefusal{Reason: "special_object_metadata", Path: name}
	}
	object := RecoverySpecialObject{Path: name, Identity: ObjectIdentity{st.Dev, st.Ino}, UID: st.Uid, GID: st.Gid, Mode: st.Mode & 07777, Links: uint64(st.Nlink), DeviceMajor: unix.Major(st.Rdev), DeviceMinor: unix.Minor(st.Rdev), Mapping: "none"}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFCHR:
		object.Type = "character_device"
		object.Mapping = "linux_fixed"
		if strings.HasSuffix(name, "/dev/userfaultfd") {
			object.Mapping = "observed_dynamic_minor_unverified"
		}
	case unix.S_IFSOCK:
		object.Type = "unix_socket"
	default:
		return &RecoveryInventoryRefusal{Reason: "unsupported_object_type", Path: name}
	}
	if s.special == nil {
		s.special = map[string]*recoverySpecial{}
	}
	s.special[name] = &recoverySpecial{stat: st, object: object}
	return nil
}

// Metadata pinning must precede a data open: O_PATH never invokes device open
// even if an uncooperative writer swaps a regular candidate after fstatat.
func openInventoryRegularOrDirectory(parent int, name string, before unix.Stat_t) (int, error) {
	kind := before.Mode & unix.S_IFMT
	if kind != unix.S_IFREG && kind != unix.S_IFDIR {
		return -1, ErrRecoveryRequired
	}
	pin, e := unix.Openat(parent, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, e
	}
	defer unix.Close(pin)
	var pinned unix.Stat_t
	if unix.Fstat(pin, &pinned) != nil || !inventorySameStat(before, pinned) {
		return -1, ErrRecoveryRequired
	}
	var fd int
	if kind == unix.S_IFDIR {
		fd, e = unix.Openat(pin, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	} else {
		fd, e = unix.Open(fmt.Sprintf("/proc/self/fd/%d", pin), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	}
	if e != nil {
		return -1, e
	}
	var opened unix.Stat_t
	if unix.Fstat(fd, &opened) != nil || !inventorySameStat(before, opened) {
		unix.Close(fd)
		return -1, ErrRecoveryRequired
	}
	return fd, nil
}
func (s *recoveryInventorySnapshot) inspectRuntimeContext(q RecoveryInventoryRequest, owner RecoveryOwnerProfile, prepared map[string]PersistentOwnership, launched map[string]LaunchedOwnership) error {
	prefix := "fleet/" + owner.OwnerOperationID + "/"
	operations := map[string]bool{}
	for name := range s.special {
		if strings.HasPrefix(name, prefix) {
			parts := strings.Split(name, "/")
			if len(parts) < 9 || parts[2] != "persistent-disks" || !operationPattern.MatchString(parts[3]) {
				return &RecoveryInventoryRefusal{Reason: "unknown_special_path", Path: name}
			}
			operations[parts[3]] = true
		}
	}
	for op := range operations {
		if !q.qualifiedLane() {
			return inventoryFailure("nonregular context requires explicit version2")
		}
		p, ok := prepared[op]
		l, launchedOK := launched[op]
		if !ok || !launchedOK || l.Validate(p) != nil {
			return inventoryFailure("nonregular owner provenance")
		}
		c := RecoveryRuntimeContext{OwnerOperationID: owner.OwnerOperationID, OperationID: op}
		base := prefix + "persistent-ownership/" + op
		for _, pair := range []struct {
			suffix string
			out    *string
		}{{".prepared.json", &c.PreparedSHA256}, {".launched.json", &c.LaunchedSHA256}} {
			f := s.files[base+pair.suffix]
			if f == nil || !f.used {
				return inventoryFailure("nonregular proof missing")
			}
			*pair.out = f.node.ContentSHA256
		}
		for _, suffix := range []string{"", "dev", "dev/net", "run"} {
			name := path.Join(c.jail(), suffix)
			d, ok := s.dirs[name]
			if !ok || d.UID != owner.RuntimeUID || d.GID != owner.RuntimeGID || d.Mode != 0700 || d.Identity.Device != p.Jail.Device || (suffix == "" && d.Identity != p.Jail) {
				return inventoryFailure("nonregular jail directory")
			}
			c.Directories = append(c.Directories, d)
			if s.contextDirs == nil {
				s.contextDirs = map[string]bool{}
			}
			s.contextDirs[name] = true
		}
		for name, special := range s.special {
			if !strings.HasPrefix(name, prefix+"persistent-disks/"+op+"/") {
				continue
			}
			if !specialObjectValid(special.object, c.jail(), owner.RuntimeUID, owner.RuntimeGID, p.Jail.Device) {
				return &RecoveryInventoryRefusal{Reason: "nonregular_binding", Path: name}
			}
			special.used = true
			c.Objects = append(c.Objects, special.object)
		}
		sort.Slice(c.Objects, func(i, j int) bool { return c.Objects[i].Path < c.Objects[j].Path })
		s.runtimeContexts = append(s.runtimeContexts, c)
	}
	return nil
}
