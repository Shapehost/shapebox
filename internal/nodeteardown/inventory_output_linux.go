package nodeteardown

import (
	"context"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// Private, read-only preflight. The caller supplies the authenticated DATA
// and workspace paths and keeps the trusted filesystem root open throughout.
// A successful check does not reserve the name. Any future writer would
// still need exclusive creation relative to the held parent.
type inventoryOutputParent struct {
	root            int
	dirs            []int
	path            string
	mount           uint64
	data, workspace string
	excluded        []int
}

func inventoryOutputName(path, data, workspace string) bool {
	for _, name := range []string{path, data, workspace} {
		if !cleanAbs(name) || name == "/" || !utf8.ValidString(name) || len(name) >= unix.PathMax {
			return false
		}
		for _, part := range strings.Split(name[1:], "/") {
			if len(part) > unix.NAME_MAX {
				return false
			}
		}
	}
	for _, tree := range append(ForbiddenOutputRoots(data), workspace) {
		if path == tree || strings.HasPrefix(path, tree+"/") {
			return false
		}
	}
	return true
}

func pinInventoryOutputParent(ctx context.Context, root *fsys, path, data, workspace string) (*inventoryOutputParent, error) {
	if !checkpointLive(ctx) || root == nil || root.rootUID != 0 || !inventoryOutputName(path, data, workspace) {
		return nil, errInventoryPreview
	}
	var storage unix.Statfs_t
	mount, err := statxMountID(root.root, "")
	if err != nil || mount == 0 || unix.Fstatfs(root.root, &storage) != nil || storage.Flags&unix.ST_RDONLY != 0 ||
		(storage.Type != unix.EXT4_SUPER_MAGIC && storage.Type != unix.XFS_SUPER_MAGIC &&
			storage.Type != unix.BTRFS_SUPER_MAGIC && storage.Type != unix.TMPFS_MAGIC) {
		return nil, errInventoryPreview
	}
	p := &inventoryOutputParent{root: root.root, path: path, mount: mount, data: data, workspace: workspace}
	if !p.walk(ctx, true) || !p.matches(ctx) {
		p.close()
		return nil, errInventoryPreview
	}
	return p, nil
}

func (p *inventoryOutputParent) close() {
	for _, fd := range p.dirs {
		unix.Close(fd)
	}
	p.dirs = nil
	for _, fd := range p.excluded {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
	p.excluded = nil
}

func (p *inventoryOutputParent) matches(ctx context.Context) bool {
	return p != nil && len(p.dirs) > 0 && p.walk(ctx, false)
}

// A protected tree may be a bind of a directory under a completely
// different prefix on the output mount. Compare device and inode at every
// depth, deliberately ignoring mount IDs for the alias check. Refuse nested
// mounts whose backing directories this comparison would not cover.
func inventoryOutputSeparate(tree int, ancestors []int, mounts []string) bool {
	var protected unix.Stat_t
	if unix.Fstat(tree, &protected) != nil {
		return false
	}
	for _, fd := range ancestors {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Dev == protected.Dev && st.Ino == protected.Ino {
			return false
		}
	}
	path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(tree))
	if err != nil || !cleanAbs(path) || path == "/" || strings.HasSuffix(path, " (deleted)") {
		return false
	}
	for _, mount := range mounts {
		if strings.HasPrefix(mount, path+"/") {
			return false
		}
	}
	return true
}

// DATA and the workspace must exist. Optional installation roots can be
// absent, but their presence and identity must remain stable across walks.
func (p *inventoryOutputParent) exclusions(ctx context.Context, pin bool) bool {
	forbidden := append(ForbiddenOutputRoots(p.data), p.workspace)
	mounts, err := mountPoints()
	if err != nil || len(mounts) == 0 || len(mounts) > maxListing || (!pin && len(p.excluded) != len(forbidden)) {
		return false
	}
	fs := fsys{root: p.root}
	for i, tree := range forbidden {
		if !checkpointLive(ctx) {
			return false
		}
		fd, err := fs.openDir(tree)
		if err == errAbsent && tree != p.data && tree != p.workspace {
			fd = -1
		} else if err != nil {
			return false
		}
		if pin {
			p.excluded = append(p.excluded, fd)
		} else if fd >= 0 {
			defer unix.Close(fd)
		}
		held := p.excluded[i]
		if fd < 0 || held < 0 {
			if fd != held {
				return false
			}
			continue
		}
		if !pin {
			original, ok := pairedRootComponent(held, tree)
			live, found := pairedRootComponent(fd, tree)
			heldMount, heldErr := statxMountID(held, "")
			currentMount, currentErr := statxMountID(fd, "")
			if !ok || !found || original != live || heldErr != nil || currentErr != nil || heldMount != currentMount {
				return false
			}
		}
		if !inventoryOutputSeparate(fd, p.dirs, mounts) {
			return false
		}
	}
	return true
}

// Pin every directory including the root. Rewalk by name and compare against
// each held inode, even if an original parent was moved under a new ancestor.
// Do not inherit service-owned exceptions or cross bind mounts.
func (p *inventoryOutputParent) walk(ctx context.Context, pin bool) bool {
	fs := fsys{root: p.root}
	parts := strings.Split(p.path, "/")
	parts[0] = "."
	dir := fs.root

	for i, part := range parts[:len(parts)-1] {
		if !checkpointLive(ctx) {
			return false
		}
		next, err := unix.Openat2(dir, part, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
			Resolve: unix.RESOLVE_NO_XDEV | unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if err != nil {
			return false
		}
		if pin {
			p.dirs = append(p.dirs, next)
		} else {
			defer unix.Close(next)
			held, ok := pairedRootComponent(p.dirs[i], part)
			named, found := pairedRootComponent(next, part)
			if !ok || !found || held != named {
				return false
			}
		}
		if fs.checkAncestor(next, "") != nil {
			return false
		}
		dir = next
	}
	if !p.exclusions(ctx, pin) {
		return false
	}
	id, err := statxMountID(dir, "")
	var st unix.Stat_t
	var storage unix.Statfs_t
	return err == nil && id == p.mount && unix.Fstatfs(dir, &storage) == nil && storage.Flags&unix.ST_RDONLY == 0 &&
		unix.Fstatat(dir, parts[len(parts)-1], &st, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT && checkpointLive(ctx)
}
