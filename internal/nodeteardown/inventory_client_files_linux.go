package nodeteardown

import (
	"context"
	"strconv"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// The planner holds DATA throughout. Resolve the service-owned directory
// relative to the verified DATA descriptor. Never extend the service UID
// exception to any ancestor of DATA.
type serviceIdentityFile struct {
	root   fsys
	host   Host
	held   *observed
	parent unix.Stat_t
}

func pinServiceIdentity(ctx context.Context, fs *fsys, layout serviceinstall.TeardownLayout, host Host) (*serviceIdentityFile, error) {
	if fs == nil || fs.rootUID != 0 || !cleanAbs(host.DataDir) || host.DataDir == "/" || host.DataInode == 0 || host.DataDevice == 0 ||
		layout.DataDir != host.DataDir || layout.State != host.DataDir+"/service-agent" || len(layout.State+"/identity.json") >= unix.PathMax {
		return nil, errInventoryPreview
	}
	p := &serviceIdentityFile{root: fsys{root: fs.root}, host: host}
	held, err := p.open(ctx)
	if err != nil {
		return nil, errInventoryPreview
	}
	p.held = held
	if unix.Fstat(held.parent, &p.parent) != nil || !p.matches(ctx) {
		p.close()
		return nil, errInventoryPreview
	}
	return p, nil
}

func (p *serviceIdentityFile) open(ctx context.Context) (*observed, error) {
	if !checkpointLive(ctx) || p.root.checkAncestor(p.root.root, "/") != nil {
		return nil, errInventoryPreview
	}
	data, err := p.root.openDir(p.host.DataDir)
	if err != nil {
		return nil, errInventoryPreview
	}
	defer unix.Close(data)
	var st unix.Stat_t
	id, err := statxMountID(data, "")
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != p.host.MountID || unix.Fstat(data, &st) != nil ||
		st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 || uint64(st.Dev) != p.host.DataDevice || st.Ino != p.host.DataInode {
		return nil, errInventoryPreview
	}
	local := fsys{root: data, owned: map[string]uint32{"/service-agent": serviceinstall.UID}}
	o, err := local.lookup("/service-agent/identity.json")
	if err != nil {
		return nil, errInventoryPreview
	}
	if !p.valid(o) || !checkpointLive(ctx) {
		o.close()
		return nil, errInventoryPreview
	}
	return o, nil
}

func (p *serviceIdentityFile) valid(o *observed) bool {
	var parent, file unix.Stat_t
	if unix.Fstat(o.parent, &parent) != nil || unix.Fstat(o.fd, &file) != nil ||
		parent.Mode != unix.S_IFDIR|0700 || parent.Uid != serviceinstall.UID || parent.Gid != serviceinstall.GID ||
		file.Mode != unix.S_IFREG|0600 || file.Uid != serviceinstall.UID || file.Gid != serviceinstall.GID ||
		file.Nlink != 1 || file.Size <= 0 || file.Size > maxIdentity || file.Size != o.st.Size || !sameInventoryFleet(file, o.st) ||
		uint64(parent.Dev) != p.host.DataDevice || file.Dev != parent.Dev {
		return false
	}
	for _, fd := range []int{o.parent, o.fd} {
		if id, err := statxMountID(fd, ""); err != nil || strconv.FormatUint(id, 10) != p.host.MountID {
			return false
		}
	}
	return true
}

func (p *serviceIdentityFile) close() {
	if p != nil && p.held != nil {
		p.held.close()
		p.held = nil
	}
}

func (p *serviceIdentityFile) matches(ctx context.Context) bool {
	if p == nil || p.held == nil {
		return false
	}
	live, err := p.open(ctx)
	if err != nil {
		return false
	}
	defer live.close()
	var parent unix.Stat_t
	return unix.Fstat(live.parent, &parent) == nil && sameInventoryFleet(parent, p.parent) &&
		sameInventoryFleet(live.st, p.held.st) && p.valid(p.held) && checkpointLive(ctx)
}

// The caller must clear the returned bytes immediately after comparison.
func (p *serviceIdentityFile) contents(ctx context.Context) ([]byte, error) {
	if !p.matches(ctx) {
		return nil, errInventoryPreview
	}
	raw := make([]byte, p.held.st.Size+1)
	n, err := unix.Pread(p.held.fd, raw, 0)
	if err != nil || int64(n) != p.held.st.Size || !p.matches(ctx) {
		clear(raw)
		return nil, errInventoryPreview
	}
	return raw[:n], nil
}
