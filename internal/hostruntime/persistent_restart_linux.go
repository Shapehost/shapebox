//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

func openRetainedJail(workspace, id string) (int, error) {
	fd, e := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, e
	}
	return walkRetainedJail(fd, id)
}

// openRetainedJailAt is openRetainedJail below the pinned workspace ws
// (SEC-90 slice 5e: the publication import).
func openRetainedJailAt(ws *os.File, id string) (int, error) {
	fd, e := dupJournalRoot(int(ws.Fd()))
	runtime.KeepAlive(ws)
	if e != nil {
		return -1, e
	}
	return walkRetainedJail(fd, id)
}

// walkRetainedJail opens the retained jail of id below the workspace
// descriptor fd, which it closes.
func walkRetainedJail(fd int, id string) (int, error) {
	for _, name := range []string{"persistent-disks", id, "jails", "firecracker", id, "root"} {
		next, e := deleteOpen(fd, name)
		unix.Close(fd)
		if e != nil {
			return -1, e
		}
		fd = next
	}
	return fd, nil
}
func openRetainedDisk(jail int, name string, uid uint32, sizes ...int64) (*os.File, retainedDiskSeal, error) {
	maximum := int64(256 << 20)
	if len(sizes) > 1 {
		return nil, retainedDiskSeal{}, ErrInvalid
	}
	if len(sizes) == 1 {
		maximum = sizes[0]
	}
	if maximum < 1 || maximum > 1<<40 {
		return nil, retainedDiskSeal{}, ErrInvalid
	}
	var seal retainedDiskSeal
	fd, e := unix.Openat2(jail, name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, seal, e
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil {
		f.Close()
		return nil, seal, e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uid || st.Nlink != 1 || st.Size <= 0 || st.Size > maximum {
		f.Close()
		return nil, seal, ErrRecoveryRequired
	}
	seal.Bytes = st.Size
	seal.Device = uint64(st.Dev)
	seal.Inode = st.Ino
	return f, seal, nil
}
func hashRetained(ctx context.Context, f *os.File, seal retainedDiskSeal) (retainedDiskSeal, error) {
	hash := sha256.New()
	reader := io.NewSectionReader(f, 0, seal.Bytes+1)
	buf := make([]byte, 1<<20)
	var total int64
	for {
		if e := ctx.Err(); e != nil {
			return seal, e
		}
		n, e := reader.Read(buf)
		if n > 0 {
			total += int64(n)
			hash.Write(buf[:n])
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return seal, e
		}
	}
	if total != seal.Bytes {
		return seal, ErrRecoveryRequired
	}
	seal.SHA256 = hex.EncodeToString(hash.Sum(nil))
	return seal, nil
}
func sealRetainedPair(ctx context.Context, p Profile, id string) (retainedDiskSeal, retainedDiskSeal, error) {
	jail, e := openRetainedJail(p.Workspace, id)
	if e != nil {
		return retainedDiskSeal{}, retainedDiskSeal{}, e
	}
	defer unix.Close(jail)
	return sealRetainedJail(ctx, p, jail)
}

// sealRetainedPairAt is sealRetainedPair below the pinned workspace ws
// (SEC-90 slice 5e: the publication import's seal).
func sealRetainedPairAt(ctx context.Context, ws *os.File, p Profile, id string) (retainedDiskSeal, retainedDiskSeal, error) {
	jail, e := openRetainedJailAt(ws, id)
	if e != nil {
		return retainedDiskSeal{}, retainedDiskSeal{}, e
	}
	defer unix.Close(jail)
	return sealRetainedJail(ctx, p, jail)
}

// sealRetainedJail hashes and fsyncs the pair in the open jail.
func sealRetainedJail(ctx context.Context, p Profile, jail int) (retainedDiskSeal, retainedDiskSeal, error) {
	var root, data retainedDiskSeal
	out := []*retainedDiskSeal{&root, &data}
	for i, name := range []string{"root.ext4", "data.ext4"} {
		f, s, e := openRetainedDisk(jail, name, p.UID, p.RuntimeShape().DiskMiB<<20)
		if e != nil {
			return root, data, e
		}
		s, e = hashRetained(ctx, f, s)
		if e == nil {
			e = f.Sync()
		}
		f.Close()
		if e != nil {
			return root, data, e
		}
		*out[i] = s
	}
	if root.Bytes+data.Bytes > p.RuntimeShape().DiskMiB<<20 {
		return root, data, ErrRecoveryRequired
	}
	return root, data, unix.Fsync(jail)
}
func sameDiskContents(a, b retainedDiskSeal) bool { return a.Bytes == b.Bytes && a.SHA256 == b.SHA256 }
func verifyRestartPair(ctx context.Context, p Profile, id string, r restartRecord, source bool) error {
	root, data, e := sealRetainedPair(ctx, p, id)
	if e != nil {
		return e
	}
	if source {
		if root != r.Root || data != r.Data {
			return ErrRecoveryRequired
		}
	} else if !sameDiskContents(root, r.Root) || !sameDiskContents(data, r.Data) {
		return ErrRecoveryRequired
	}
	return nil
}
func makeRestartJail(p Profile, id string) (int, error) {
	fd, e := unix.Open(p.Workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, e
	}
	return makeJailBelow(fd, id)
}

// makeRestartJailAt is makeRestartJail below the pinned workspace ws
// (SEC-90 slice 5e: the publication import's allocation).
func makeRestartJailAt(ws *os.File, id string) (int, error) {
	fd, e := dupJournalRoot(int(ws.Fd()))
	runtime.KeepAlive(ws)
	if e != nil {
		return -1, e
	}
	return makeJailBelow(fd, id)
}

// makeJailBelow creates and opens the retained jail of id below the
// workspace descriptor fd, which it closes.
func makeJailBelow(fd int, id string) (int, error) {
	var e error
	for _, name := range []string{"persistent-disks", id, "jails", "firecracker", id, "root"} {
		if e = unix.Mkdirat(fd, name, 0700); e != nil && e != unix.EEXIST {
			unix.Close(fd)
			return -1, e
		}
		next, e := deleteOpen(fd, name)
		if e != nil {
			unix.Close(fd)
			return -1, e
		}
		var st unix.Stat_t
		if e = unix.Fstat(next, &st); e == nil && (st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700) {
			e = ErrRecoveryRequired
		}
		if e == nil {
			e = unix.Fsync(fd)
		}
		unix.Close(fd)
		if e != nil {
			unix.Close(next)
			return -1, e
		}
		fd = next
	}
	return fd, nil
}
func cloneRetainedPair(ctx context.Context, p Profile, r restartRecord, clone func(int, int) error) error {
	if e := verifyRestartPair(ctx, p, r.Spec.PreviousOperationID, r, true); e != nil {
		return e
	}
	source, e := openRetainedJail(p.Workspace, r.Spec.PreviousOperationID)
	if e != nil {
		return e
	}
	defer unix.Close(source)
	dest, e := makeRestartJail(p, r.Spec.OperationID)
	if e != nil {
		return e
	}
	defer unix.Close(dest)
	for i, name := range []string{"root.ext4", "data.ext4"} {
		expected := r.Root
		if i == 1 {
			expected = r.Data
		}
		src, seal, e := openRetainedDisk(source, name, p.UID, p.RuntimeShape().DiskMiB<<20)
		if e != nil {
			return e
		}
		seal, e = hashRetained(ctx, src, seal)
		if e != nil || seal != expected {
			src.Close()
			return errors.Join(e, ErrRecoveryRequired)
		}
		fd, e := unix.Openat(dest, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if e != nil {
			src.Close()
			return e
		}
		out := os.NewFile(uintptr(fd), name)
		if e = ctx.Err(); e == nil {
			e = clone(fd, int(src.Fd()))
		}
		src.Close()
		if e == nil {
			e = setArtifactOwnerAndMode(ctx, out, p.UID, p.GID, 0600)
		}
		if e == nil {
			e = out.Sync()
		}
		out.Close()
		if e != nil {
			return e
		}
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = unix.Fsync(dest); e != nil {
		return e
	}
	if e = verifyRestartPair(ctx, p, r.Spec.OperationID, r, false); e != nil {
		return e
	}
	return verifyRestartPair(ctx, p, r.Spec.PreviousOperationID, r, true)
}
func prepareRestartHandoff(ctx context.Context, p Profile, phase restartPhase) error {
	return prepareRestartHandoffWithClone(ctx, p, phase, unix.IoctlFileClone)
}
func prepareRestartHandoffWithClone(ctx context.Context, p Profile, phase restartPhase, clone func(int, int) error) error {
	r := phase.Record
	s := r.Spec
	if !r.valid() || phase.Launch {
		return ErrRecoveryRequired
	}
	for _, id := range []string{s.PreviousOperationID, s.OperationID} {
		if e := persistentDeleteResourcesAbsent(id); e != nil {
			return e
		}
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if !phase.Prepared {
		// No launch boundary exists. Remove only this exact intent's owned partial
		// staging tree and rebuild both images from the still-authoritative source.
		if e := removePersistentOwned(p.Workspace, s.OperationID); e != nil {
			return e
		}
		if e := cloneRetainedPair(ctx, p, r, clone); e != nil {
			return e
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := writeRestartPhase(p.Workspace, s.OperationID+".prepared.json", r); e != nil {
			return e
		}
	}
	if e := verifyRestartPair(ctx, p, s.OperationID, r, false); e != nil {
		return e
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if !phase.Committed {
		if e := writeRestartPhase(p.Workspace, s.PreviousOperationID+".successor.json", r); e != nil {
			return e
		}
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	// The complete prepared pair is durable before ownership is consumed; the
	// old tree is retired before a new process can mutate the successor images.
	if e := removePersistentOwned(p.Workspace, s.PreviousOperationID); e != nil {
		return e
	}
	if e := persistentDeletedAbsent(p.Workspace, s.PreviousOperationID); e != nil {
		return e
	}
	return writeRestartPhase(p.Workspace, s.PreviousOperationID+".retired.json", r)
}

func retiredRestartCount(workspace string, history map[string]PersistentStatus) (int, error) {
	lineage, e := readRestartLineage(workspace)
	if e != nil {
		return 0, e
	}
	count := 0
	for _, p := range lineage.Records {
		if !p.Retired {
			continue
		}
		s := p.Record.Spec
		old, ok := history[s.PreviousOperationID]
		if !ok || old.CommandSHA256 != s.PreviousCommandSHA256 || old.ProfileSHA256 != p.Record.ProfileSHA256 || !old.ValidObservation() {
			return 0, ErrRecoveryRequired
		}
		if e = persistentDeletedAbsent(workspace, s.PreviousOperationID); e != nil {
			return 0, e
		}
		count++
	}
	return count, nil
}

// preparedWorkSafe validates the staging tree immediately before the existing
// backend adds pinned executables/kernel. It never substitutes template disks.
func preparedWorkSafe(p Profile, id string) error {
	fd, e := openRetainedJail(p.Workspace, id)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	for _, name := range []string{"root.ext4", "data.ext4"} {
		f, _, e := openRetainedDisk(fd, name, p.UID, p.RuntimeShape().DiskMiB<<20)
		if e != nil {
			return e
		}
		f.Close()
	}
	st, e := os.Lstat(filepath.Join(p.Workspace, "persistent-disks", id))
	if e != nil || !st.IsDir() || !ownedByCurrentUser(st) || st.Mode().Perm() != 0700 {
		return ErrRecoveryRequired
	}
	return nil
}
