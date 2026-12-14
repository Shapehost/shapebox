package nodeteardown

import (
	"bytes"
	"context"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

// Private, same-boot observation only. The caller verifies the host, holds
// exclusive custody (including DATA) and checks the journals separately.
// Never inspect the old source names: a later installation can reuse them.
func retainedArchivesMatch(ctx context.Context, env Environment, root *fsys, host Host, pins []retainedPin, observed retainedObservation) bool {
	return inspectRetainedArchives(ctx, env, root, host, pins, observed) != nil
}

func inspectRetainedArchives(ctx context.Context, env Environment, root *fsys, host Host, pins []retainedPin, observed retainedObservation) map[string]retainedArchiveStamp {
	if ctx == nil || ctx.Err() != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if !checkpointLive(ctx) || root == nil || root.rootUID != 0 || env.RootUID != 0 || env.RootGID != 0 ||
		env.Mounts == nil || env.FilesystemUUID == nil || !retainedChainMatches(host, pins, observed) || !checkpointLive(ctx) {
		return nil
	}
	// Never inherit the service-state ownership exception from the planner.
	fs := &fsys{root: root.root}
	anchors := make(map[string]Anchor, len(observed.Anchors))
	for _, a := range observed.Anchors {
		anchors[a.Path] = a
	}
	targets := maps.Clone(observed.Targets)
	// A moved archive payload must never be treated as an owner file, even
	// when it has the right size, protection and link count.
	reserved := make(map[[2]uint64]string, len(targets))
	for path, target := range targets {
		reserved[[2]uint64{target.Device, target.Inode}] = path
	}
	// Compare two complete inventories including owner-file identity and
	// change times. Reads can advance atime, which is intentionally excluded.
	read := func() map[string]retainedArchiveStamp {
		if !checkpointLive(ctx) || fs.checkAncestor(fs.root, "/") != nil {
			return nil
		}
		data, err := fs.openDir(host.DataDir)
		if err != nil {
			return nil
		}
		defer unix.Close(data)
		if !retainedDataMatches(data, host) {
			return nil
		}
		uuid, err := env.FilesystemUUID(data)
		if err != nil || uuid != host.FilesystemUUID || !checkpointLive(ctx) {
			return nil
		}
		// The UUID lookup can block across a mount change. List mounts
		// afterwards, then check both the held DATA and its protected name
		// again before inspecting any archive. Neither callback is a lock.
		mounts, err := env.Mounts()
		if err != nil || len(mounts) > maxListing || !checkpointLive(ctx) {
			return nil
		}
		for _, m := range mounts {
			if !cleanAbs(m) || len(m) >= unix.PathMax || !checkpointLive(ctx) {
				return nil
			}
			for name := range anchors {
				if m == name || strings.HasPrefix(m, name+"/") {
					return nil
				}
			}
		}
		if fs.checkAncestor(fs.root, "/") != nil || !retainedDataMatches(data, host) {
			return nil
		}
		named, err := fs.openDir(host.DataDir)
		if err != nil {
			return nil
		}
		defer unix.Close(named)
		if !retainedDataMatches(named, host) || !checkpointLive(ctx) {
			return nil
		}
		scan := retainedArchiveScan{ctx: ctx, anchors: anchors, targets: targets, reserved: reserved, seen: map[[2]uint64]bool{}, stamps: map[string]retainedArchiveStamp{}}
		for _, dir := range append(systemArchiveRoots(), host.DataDir) {
			if !scan.root(fs, dir, host) {
				return nil
			}
		}
		if len(scan.stamps) != 4+2*len(anchors)+len(targets) || !checkpointLive(ctx) {
			return nil
		}
		return scan.stamps
	}
	before := read()
	if before == nil || !maps.Equal(before, read()) || !checkpointLive(ctx) {
		return nil
	}
	return before
}

func retainedDataMatches(fd int, host Host) bool {
	var st unix.Stat_t
	mount, err := mountIDAt(fd, "")
	return err == nil && mount != 0 && strconv.FormatUint(mount, 10) == host.MountID &&
		unix.Fstat(fd, &st) == nil && st.Mode == unix.S_IFDIR|0700 && st.Uid == 0 && st.Gid == 0 &&
		uint64(st.Dev) == host.DataDevice && st.Ino == host.DataInode
}

type retainedArchiveStamp struct {
	id      Identity
	changed unix.Timespec
	size    int64
	mount   uint64
}

type retainedArchiveScan struct {
	ctx      context.Context
	anchors  map[string]Anchor
	targets  map[string]Identity
	reserved map[[2]uint64]string
	seen     map[[2]uint64]bool
	stamps   map[string]retainedArchiveStamp
}

func (s *retainedArchiveScan) record(name string, st unix.Stat_t, mount uint64) bool {
	key := [2]uint64{uint64(st.Dev), st.Ino}
	if dest, ok := s.reserved[key]; ok && dest != name {
		return false
	}
	if !checkpointLive(s.ctx) || s.seen[key] || st.Ino == 0 || st.Nlink == 0 || mount == 0 {
		return false
	}
	s.seen[key] = true
	s.stamps[name] = retainedArchiveStamp{*identityOf(st), st.Ctim, st.Size, mount}
	return true
}

func (s *retainedArchiveScan) root(fs *fsys, dir string, host Host) bool {
	if !checkpointLive(s.ctx) {
		return false
	}
	fd, err := fs.openDir(dir)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	mount, err := mountIDAt(fd, "")
	var st unix.Stat_t
	if err != nil || unix.Fstat(fd, &st) != nil || !s.record(dir, st, mount) {
		return false
	}
	if dir == host.DataDir && (uint64(st.Dev) != host.DataDevice || st.Ino != host.DataInode || strconv.FormatUint(mount, 10) != host.MountID) {
		return false
	}
	stamp, err := fsidentity.ObserveFD(fd, uint64(st.Dev))
	if err != nil {
		return false
	}
	names, err := dirNames(fd, maxListing)
	if err != nil {
		return false
	}
	for _, name := range names {
		if !checkpointLive(s.ctx) {
			return false
		}
		if !foreignAnchor(name, dir == host.DataDir) {
			continue
		}
		a, ok := s.anchors[dir+"/"+name]
		if !ok || a.Root != dir || a.Device != uint64(st.Dev) || a.Stamp != stamp || !s.anchor(fd, name, a, mount) {
			return false
		}
	}
	var live unix.Stat_t
	return unix.Fstat(fd, &live) == nil && st.Ctim == live.Ctim
}

func (s *retainedArchiveScan) anchor(root int, name string, a Anchor, mount uint64) bool {
	var st unix.Stat_t
	if unix.Fstatat(root, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 ||
		uint64(st.Dev) != a.Device || st.Ino != a.Inode || !s.record(a.Path, st, mount) {
		return false
	}
	fd, err := unix.Openat2(root, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV | unix.RESOLVE_BENEATH})
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	var now unix.Stat_t
	if unix.Fstat(fd, &now) != nil || now.Dev != st.Dev || now.Ino != st.Ino || now.Ctim != st.Ctim {
		return false
	}
	names, err := dirNames(fd, len(s.targets)+1)
	if err != nil {
		return false
	}
	owner := false
	for _, entry := range names {
		full := a.Path + "/" + entry
		var item unix.Stat_t
		// A same-device bind mount can preserve the inode and appear after
		// the mount inventory. Check the destination itself without opening it.
		entryMount, err := mountIDAt(fd, entry)
		if err != nil || entryMount != mount || unix.Fstatat(fd, entry, &item, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			uint64(item.Dev) != a.Device || !s.record(full, item, entryMount) {
			return false
		}
		if entry == AnchorOwnerName {
			expected := (&applier{sha: strings.TrimPrefix(name, AnchorPrefix)}).ownerRecord(a.Root)
			if !retainedOwnerMatches(fd, item, expected) {
				return false
			}
			owner = true
			continue
		}
		// Archive destinations are metadata-only, including secrets, symlinks
		// and opaque service directories. Payload hashes and symlink text are
		// original receipt claims, not fresh measurements.
		want, ok := s.targets[full]
		if !ok || want.Stamp != a.Stamp {
			return false
		}
		want.Stamp, want.SHA256, want.Target = fsidentity.Stamp{}, "", ""
		if *identityOf(item) != want {
			return false
		}
	}
	return owner && unix.Fstatat(root, name, &now, unix.AT_SYMLINK_NOFOLLOW) == nil && now.Dev == st.Dev && now.Ino == st.Ino && now.Ctim == st.Ctim
}

func retainedOwnerMatches(anchor int, st unix.Stat_t, expected []byte) bool {
	if st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || st.Size != int64(len(expected)) || st.Size > 4096 {
		return false
	}
	fd, err := unix.Openat2(anchor, AnchorOwnerName, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOCTTY, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV | unix.RESOLVE_BENEATH})
	if err != nil {
		return false
	}
	o := observed{fd: fd, parent: -1, name: AnchorOwnerName}
	defer o.close()
	if unix.Fstat(fd, &o.st) != nil || o.st.Dev != st.Dev || o.st.Ino != st.Ino || o.st.Ctim != st.Ctim {
		return false
	}
	raw, err := o.readAll(4096)
	var now unix.Stat_t
	return err == nil && bytes.Equal(raw, expected) && unix.Fstatat(anchor, AnchorOwnerName, &now, unix.AT_SYMLINK_NOFOLLOW) == nil && now.Dev == st.Dev && now.Ino == st.Ino && now.Ctim == st.Ctim
}
