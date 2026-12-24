package nodeteardown

import (
	"context"
	"os"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/inventorycodec"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// Private, read-only preflight. The caller supplies the authenticated DATA
// and workspace paths and keeps the trusted filesystem root open throughout.
// A successful check does not reserve the name. Any future writer would
// still need exclusive creation relative to the held parent.
type inventoryOutputParent struct {
	root              int
	dirs              []int
	path              string
	mount             uint64
	data, workspace   string
	pairedRoot        *pairedRootPin
	reviewedWorkspace Identity
	heldData          *os.File // Borrowed from the planner. Filesystem-only tests omit it.
	excluded          []inventoryOutputExclusion
	recovery          []serviceinstall.InstallRecord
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

// Scoped to buildForReview's locked paired callback. The workspace cannot
// be recycled between the final graph walk and the first exclusion walk.
type pairedOutputReview struct {
	acceptance       hostruntime.QualificationProvenanceAcceptance
	verifyAcceptance func(context.Context) bool
	root             *pairedRootPin
	review           pairedInventoryReview
	terminals        []hostruntime.TeardownTerminal
	rebuild, repeat  func() bool
}

func (r *pairedOutputReview) close() {
	if r.root != nil {
		r.root.close()
	}
	*r = pairedOutputReview{}
}

// The ordinary review has no blocked plan or paired workspace binding.
func (p *planner) pinInventoryOutputParent(path string, review verifiedInventory) (*inventoryOutputParent, error) {
	return p.pinReviewedOutput(path, review, nil)
}

func (p *planner) pinPairedInventoryOutputParent(path string, candidate Plan) (*inventoryOutputParent, error) {
	if p == nil || p.pairedOutput == nil {
		return nil, errInventoryPreview
	}
	return p.pinReviewedOutput(path, p.pairedOutput.review.verifiedInventory, &candidate)
}

// Never accept recovery paths supplied separately from the reviewed plan.
func (p *planner) pinReviewedOutput(path string, review verifiedInventory, candidate *Plan) (*inventoryOutputParent, error) {
	if p == nil || !checkpointLive(p.ctx) || p.fs == nil || p.env.heldData == nil || p.shape != ShapeComplete ||
		p.env.heldData.Name() != p.ip.Config.Installer.DataDir || review.preview.Version != 2 || review.preview.InstallPlanSHA256 != p.ip.Digest ||
		serviceinstall.ValidatePlan(p.ip) != nil || p.ip.SmokeProfile == nil {
		return nil, errInventoryPreview
	}
	raw := p.profileBytes(serviceinstall.TeardownConfigRoot+"/smoke-profile.json", *p.ip.SmokeProfile)
	profile, err := inventorycodec.DecodeTeardownProfile(raw, maxConfigFile)
	if err != nil {
		return nil, errInventoryPreview
	}
	var recovery []serviceinstall.InstallRecord
	if r := p.ip.RebootRecovery; r != nil {
		recovery = append([]serviceinstall.InstallRecord{r.State}, r.Parents...)
	}
	output := &inventoryOutputParent{path: path, data: p.ip.Config.Installer.DataDir, workspace: profile.Workspace, recovery: recovery, heldData: p.env.heldData}
	if candidate == nil {
		if p.pairedOutput != nil || p.blockedDigest != "" || len(p.unattributed) != 0 || review.paired {
			return nil, errInventoryPreview
		}
	} else {
		scope := p.pairedOutput
		if scope == nil || scope.root == nil || !scope.review.paired || !review.paired ||
			scope.review.blockedDigest != p.blockedDigest || !slices.Equal(scope.review.blockers, p.unattributed) ||
			scope.review.workspace != profile.Workspace || candidate.Install.PlanDigest != p.ip.Digest ||
			candidate.Host.DataDir != output.data || !scope.review.matchesPlan(*candidate) {
			return nil, errInventoryPreview
		}
		output.pairedRoot = scope.root
		output.reviewedWorkspace = scope.review.identity
	}
	return output.pin(p.ctx, p.fs)
}

func (p *inventoryOutputParent) pin(ctx context.Context, root *fsys) (*inventoryOutputParent, error) {
	if !checkpointLive(ctx) || root == nil || root.rootUID != 0 || !inventoryOutputName(p.path, p.data, p.workspace) {
		return nil, errInventoryPreview
	}
	for _, r := range p.recovery {
		if p.path == r.Path || strings.HasPrefix(p.path, r.Path+"/") {
			return nil, errInventoryPreview
		}
	}
	var storage unix.Statfs_t
	mount, err := statxMountID(root.root, "")
	if err != nil || mount == 0 || unix.Fstatfs(root.root, &storage) != nil || storage.Flags&unix.ST_RDONLY != 0 ||
		(storage.Type != unix.EXT4_SUPER_MAGIC && storage.Type != unix.XFS_SUPER_MAGIC &&
			storage.Type != unix.BTRFS_SUPER_MAGIC && storage.Type != unix.TMPFS_MAGIC) {
		return nil, errInventoryPreview
	}
	p.root, p.mount = root.root, mount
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
	for _, tree := range p.excluded {
		unix.Close(tree.fd)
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

// If an optional root is missing, pin its deepest existing ancestor.
// An unused name directly in that directory could be the missing component
// through a bind alias or filesystem case folding. Refuse all such siblings
// without trying to infer the filesystem's filename equivalence rules.
type inventoryOutputExclusion struct {
	fd     int
	prefix string
}

func missingOutputSeparate(ancestor, outputParent int) bool {
	var a, b unix.Stat_t
	return unix.Fstat(ancestor, &a) == nil && unix.Fstat(outputParent, &b) == nil &&
		(a.Dev != b.Dev || a.Ino != b.Ino)
}

func openOutputExclusion(fs *fsys, tree string, required bool) (inventoryOutputExclusion, bool) {
	prefix, missing := tree, ""
	for {
		fd, err := fs.openDir(prefix)
		if err == errAbsent && !required && prefix != "/" {
			missing, prefix = path.Base(prefix), path.Dir(prefix)
			continue
		}
		if err != nil {
			return inventoryOutputExclusion{}, false
		}
		if missing != "" {
			var st unix.Stat_t
			if unix.Fstatat(fd, missing, &st, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) != unix.ENOENT {
				unix.Close(fd)
				return inventoryOutputExclusion{}, false
			}
		}
		return inventoryOutputExclusion{fd, prefix}, true
	}
}

// Match the freshly opened DATA exclusion to the borrowed lock descriptor.
// Probe through the independent description first, as in pinInventoryRoot,
// so a missing or shared lock cannot pass by being acquired or upgraded.
func (p *inventoryOutputParent) dataLocked(named int) bool {
	defer runtime.KeepAlive(p.heldData)
	fd := int(p.heldData.Fd())
	held, ok := pairedRootComponent(fd, p.data)
	live, found := pairedRootComponent(named, p.data)
	if !ok || !found || held != live || held.Mode != 0700 {
		return false
	}
	mount, err := statxMountID(fd, "")
	other, e := statxMountID(named, "")
	return err == nil && e == nil && mount != 0 && mount == other &&
		unix.Flock(named, unix.LOCK_SH|unix.LOCK_NB) == unix.EWOULDBLOCK &&
		unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) == nil
}

// Compare against the recorded identity as well as the still-open chain.
// Metadata changes to the same inode affect held and fresh descriptors alike.
func (p *inventoryOutputParent) workspaceMatches(named int) bool {
	root := p.pairedRoot
	if len(root.children) == 0 || len(root.children) != len(root.descriptor.Components) ||
		root.descriptor.Components[len(root.children)-1].Path != p.workspace {
		return false
	}
	original := root.children[len(root.children)-1]
	for _, fd := range []int{original, named} {
		var st unix.Stat_t
		mount, err := statxMountID(fd, "")
		if err != nil || mount == 0 || mount != root.mount || unix.Fstat(fd, &st) != nil || st.Nlink == 0 || *identityOf(st) != p.reviewedWorkspace {
			return false
		}
	}
	return true
}

// Compare with the installation record on each walk. A chmod or chown
// affects both held and newly opened descriptors of the same directory.
func inventoryRecoveryMatches(fd int, expected serviceinstall.InstallRecord) bool {
	current, ok := pairedRootComponent(fd, expected.Path)
	if !ok || current.Identity.Inode != expected.Inode || current.UID != expected.UID ||
		current.GID != expected.GID || current.Mode&0777 != expected.Mode {
		return false
	}
	stamp, err := fsidentity.ObserveFD(fd, current.Identity.Device)
	return err == nil && expected.Stamp.Matches(expected.Device, current.Identity.Device, stamp)
}

// DATA, workspace and recovery roots must exist. Optional installation roots can be
// absent, but their presence and identity must remain stable across walks.
func (p *inventoryOutputParent) exclusions(ctx context.Context, pin bool) bool {
	forbidden := append(ForbiddenOutputRoots(p.data), p.workspace)
	recoveryStart := len(forbidden)
	for _, record := range p.recovery {
		forbidden = append(forbidden, record.Path)
	}
	mounts, err := mountPoints()
	if err != nil || len(mounts) == 0 || len(mounts) > maxListing || (!pin && len(p.excluded) != len(forbidden)) {
		return false
	}
	fs := fsys{root: p.root}
	for i, tree := range forbidden {
		if !checkpointLive(ctx) {
			return false
		}
		current, ok := openOutputExclusion(&fs, tree, i >= recoveryStart || tree == p.data || tree == p.workspace)
		if !ok {
			return false
		}
		if pin {
			p.excluded = append(p.excluded, current)
		} else {
			defer unix.Close(current.fd)
			held := p.excluded[i]
			original, ok := pairedRootComponent(held.fd, held.prefix)
			live, found := pairedRootComponent(current.fd, current.prefix)
			heldMount, heldErr := statxMountID(held.fd, "")
			currentMount, currentErr := statxMountID(current.fd, "")
			if !ok || !found || original != live || heldErr != nil || currentErr != nil || heldMount != currentMount {
				return false
			}
		}
		if tree == p.data && p.heldData != nil && !p.dataLocked(current.fd) {
			return false
		}
		if tree == p.workspace && p.pairedRoot != nil && !p.workspaceMatches(current.fd) {
			return false
		}
		if i >= recoveryStart && !inventoryRecoveryMatches(current.fd, p.recovery[i-recoveryStart]) {
			return false
		}
		if current.prefix != tree {
			if !missingOutputSeparate(current.fd, p.dirs[len(p.dirs)-1]) {
				return false
			}
		} else if !inventoryOutputSeparate(current.fd, p.dirs, mounts) {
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
