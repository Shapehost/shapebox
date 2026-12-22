package nodeteardown

import (
	"context"
	"io"
	"time"

	"golang.org/x/sys/unix"
)

// Private, read-only input for a checkpoint, installation plan or review record. One review
// owns the descriptors until close. The file's SHA-256 and the witness key
// still come from independent custody. Opening pins identity but reads no bytes.
type inventoryInputFile struct {
	fs    *fsys
	path  string
	held  *observed
	mount uint64
	limit int64
}

// Match teardownproof.ReadAssignmentCheckpoint's 1 KiB plus its EOF probe.
const checkpointReadSize = 1025

func checkpointLive(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	deadline, ok := ctx.Deadline()
	return ok && time.Now().Before(deadline)
}

func checkpointFileShape(s unix.Stat_t) bool {
	return inventoryInputShape(s, checkpointReadSize-1)
}

func inventoryInputShape(s unix.Stat_t, limit int64) bool {
	return s.Uid == 0 && s.Gid == 0 && s.Nlink == 1 && s.Size > 0 && s.Size <= limit &&
		(s.Mode == unix.S_IFREG|0400 || s.Mode == unix.S_IFREG|0600)
}

func pinInventoryCheckpoint(ctx context.Context, root *fsys, path string) (*inventoryInputFile, error) {
	return pinInventoryInput(ctx, root, path, checkpointReadSize-1)
}

// Borrow an independently held filesystem root for the whole review. Never
// inherit the planner's service-owned path exceptions. Use a protected local
// directory and refuse mount substitution at the final name.
func pinInventoryInput(ctx context.Context, root *fsys, path string, limit int64) (*inventoryInputFile, error) {
	if limit <= 0 || (limit > maxConfigFile && limit != int64(maxPairedRecordBytes)) {
		return nil, errInventoryPreview
	}
	if !checkpointLive(ctx) || root == nil || root.rootUID != 0 || len(path) >= unix.PathMax {
		return nil, errInventoryPreview
	}
	fs := &fsys{root: root.root}
	if fs.checkAncestor(fs.root, "/") != nil {
		return nil, errInventoryPreview
	}
	o, err := fs.lookup(path)
	if err != nil {
		return nil, errInventoryPreview
	}
	mount, err := statxMountID(o.parent, "")
	var storage unix.Statfs_t
	if err != nil || mount == 0 || !inventoryInputShape(o.st, limit) || unix.Fstatfs(o.fd, &storage) != nil ||
		(storage.Type != unix.EXT4_SUPER_MAGIC && storage.Type != unix.XFS_SUPER_MAGIC &&
			storage.Type != unix.BTRFS_SUPER_MAGIC && storage.Type != unix.TMPFS_MAGIC) {
		o.close()
		return nil, errInventoryPreview
	}
	p := &inventoryInputFile{fs: fs, path: path, held: o, mount: mount, limit: limit}
	if !p.matches(ctx) {
		p.close()
		return nil, errInventoryPreview
	}
	return p, nil
}

func (p *inventoryInputFile) close() {
	if p.held != nil {
		p.held.close()
		p.held = nil
	}
}

// Rewalk all protected ancestors. Compare the parent and file against the
// held descriptors, including changes in place. Reads may update atime.
func (p *inventoryInputFile) matches(ctx context.Context) bool {
	if p == nil || p.held == nil || !checkpointLive(ctx) || p.fs.checkAncestor(p.fs.root, "/") != nil {
		return false
	}
	live, err := p.fs.lookup(p.path)
	if err != nil {
		return false
	}
	defer live.close()
	var parent, named, held unix.Stat_t
	if !inventoryInputShape(live.st, p.limit) || unix.Fstat(p.held.parent, &parent) != nil ||
		unix.Fstat(live.parent, &named) != nil || parent.Dev != named.Dev || parent.Ino != named.Ino ||
		unix.Fstat(p.held.fd, &held) != nil {
		return false
	}
	for _, fd := range []int{live.parent, live.fd, p.held.fd} {
		if id, err := statxMountID(fd, ""); err != nil || id != p.mount {
			return false
		}
	}
	for _, s := range []unix.Stat_t{held, live.st} {
		old := p.held.st
		if !inventoryInputShape(s, p.limit) || s.Dev != old.Dev || s.Ino != old.Ino || s.Mode != old.Mode ||
			s.Size != old.Size || s.Ctim != old.Ctim || s.Mtim != old.Mtim {
			return false
		}
	}
	return checkpointLive(ctx)
}

func (p *inventoryInputFile) contents(ctx context.Context) ([]byte, error) {
	if !p.matches(ctx) {
		return nil, errInventoryPreview
	}
	buf := make([]byte, p.held.st.Size+1)
	n, err := unix.Pread(p.held.fd, buf, 0)
	if err != nil || int64(n) != p.held.st.Size || !p.matches(ctx) {
		return nil, errInventoryPreview
	}
	return buf[:n], nil
}

func (p *inventoryInputFile) read(ctx context.Context, dst []byte) (int, error) {
	if p == nil || p.limit != checkpointReadSize-1 || len(dst) != checkpointReadSize {
		return 0, errInventoryPreview
	}
	b, err := p.contents(ctx)
	if err != nil {
		return 0, err
	}
	return copy(dst, b), io.EOF
}
