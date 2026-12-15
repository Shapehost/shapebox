package nodeteardown

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

// Private read-only entry point. The regular planner checks the installation,
// decision, drain and workspace first. Discard its still-blocked plan.
func previewPairedInventory(ctx context.Context, in Input, signed inventoryExport, review inventoryReview, local inventoryObservation) (inventoryPreview, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || in.ownJournal != "" || in.Decision == nil || review.observe == nil {
		return inventoryPreview{}, errInventoryPreview
	}
	deadline, bounded := ctx.Deadline()
	if !bounded || !time.Now().Before(deadline) {
		return inventoryPreview{}, errInventoryPreview
	}
	var preview inventoryPreview
	plan, err := buildWithLockedReview(ctx, ProductionEnvironment(), in, func(p *planner, host Host, revalidate func() bool) error {
		var err error
		preview, err = p.comparePairedInventoryLocked(signed, review, local, host, revalidate)
		return err
	})
	if err != nil || plan.Applicable || ctx.Err() != nil || !time.Now().Before(deadline) || preview.Version != 2 {
		return inventoryPreview{}, errInventoryPreview
	}
	return preview, nil
}

// Reopen DATA through the planner's checked ancestors to verify its name,
// then descend from the original installer lock. Retain all child descriptors
// until the last identity comparison to prevent inode reuse.
type pairedRootPin struct {
	descriptor hostruntime.RecoveryRootDescriptor
	mount      uint64
	children   []int
}

func (r *pairedRootPin) close() {
	for _, fd := range r.children {
		unix.Close(fd)
	}
	r.children = nil
}

func pairedRootComponent(fd int, name string) (hostruntime.RecoveryRootComponent, bool) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Nlink == 0 {
		return hostruntime.RecoveryRootComponent{}, false
	}
	return hostruntime.RecoveryRootComponent{Path: name, Identity: hostruntime.ObjectIdentity{Device: st.Dev, Inode: st.Ino}, UID: st.Uid, GID: st.Gid, Mode: st.Mode & 07777}, true
}

func (p *planner) pinPairedRoot(host Host, workspace string) (*pairedRootPin, error) {
	return p.pinInventoryRoot(host, workspace, pairedWorkspacePath)
}

func (p *planner) pinInventoryRoot(host Host, workspace string, scope func(string, string, []Unattributed, []string) ([]string, bool)) (*pairedRootPin, error) {
	data := p.env.heldData
	if data == nil || p.env.Mounts == nil || data.Name() != p.layout.DataDir || data.Name() != host.DataDir || p.ctx.Err() != nil {
		return nil, errInventoryPreview
	}
	defer runtime.KeepAlive(data)
	mounts, err := p.env.Mounts()
	names, valid := scope(host.DataDir, workspace, p.unattributed, mounts)
	if err != nil || !valid {
		return nil, errInventoryPreview
	}
	parent := int(data.Fd())
	named, err := p.fs.openDir(host.DataDir)
	if err != nil {
		return nil, errInventoryPreview
	}
	defer unix.Close(named)
	held, ok := pairedRootComponent(parent, host.DataDir)
	live, found := pairedRootComponent(named, host.DataDir)
	if !ok || !found || held != live || held.Mode != 0700 || held.Identity.Device != host.DataDevice || held.Identity.Inode != host.DataInode {
		return nil, errInventoryPreview
	}
	// LOCK_EX on the borrowed descriptor alone would silently acquire a
	// missing lock or upgrade a shared one. An independent open description
	// must be denied a shared lock, and the original must own the exclusion.
	if unix.Flock(named, unix.LOCK_SH|unix.LOCK_NB) != unix.EWOULDBLOCK ||
		unix.Flock(parent, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, errInventoryPreview
	}
	mount, err := statxMountID(parent, "")
	other, e := statxMountID(named, "")
	var fs unix.Statfs_t
	if err != nil || e != nil || mount == 0 || strconv.FormatUint(mount, 10) != host.MountID || mount != other || unix.Fstatfs(parent, &fs) != nil {
		return nil, errInventoryPreview
	}
	pin := &pairedRootPin{mount: mount, descriptor: hostruntime.RecoveryRootDescriptor{Version: 1, AllowedParent: held, FilesystemType: int64(fs.Type)}}
	name := host.DataDir
	for _, part := range names {
		child, err := unix.Openat2(parent, part, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_NO_XDEV | unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if err != nil {
			pin.close()
			return nil, errInventoryPreview
		}
		pin.children = append(pin.children, child)
		name += "/" + part
		component, ok := pairedRootComponent(child, name)
		if !ok {
			pin.close()
			return nil, errInventoryPreview
		}
		pin.descriptor.Components = append(pin.descriptor.Components, component)
		parent = child
	}
	if !pin.descriptor.Valid() {
		pin.close()
		return nil, errInventoryPreview
	}
	return pin, nil
}
