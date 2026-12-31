//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"context"
	"os"
	"strconv"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

// Complete the independent serial review before provisioning the witness.
// Announce availability only after the listener and private role files
// exist. Finish all authenticated live operations before read-only custody.
func (l *ins01Link) acceptReview(ctx, step context.Context, bundle serviceinstall.INS01ChildChannels, offer ins01CoordinateOffer, doc []byte) (result error) {
	digest := ins01Digest(doc)
	if !serviceinstall.INS01RollbackPair || offer.Registration.Rollback == nil || !ins01HealthActive(step) ||
		l.approveReview(step, digest) != nil || !ins01HealthActive(step) {
		return errINS01Peer
	}
	h, err := l.rollbackCustody(ctx, bundle, *offer.Registration.Rollback, digest, offer.ObserveUntil)
	if err != nil {
		return errINS01Peer
	}
	defer func() {
		if h.close() != nil {
			result = errINS01Peer
		}
	}()
	if h.installed || l.materializeReview(bundle, doc) != nil || !ins01HealthActive(step) ||
		l.armedReview(ctx, step, offer, digest, h.coordinate) != nil || h.serveSettlement(ctx) != nil {
		return errINS01Peer
	}
	return nil
}

// The signed CLI takes a single review directory. Keep every key on the
// operator tmpfs and give only its archive subdirectory the identity of
// the vault's ext4 directory. Never copy or move the confirmation.
const (
	ins01ConfirmationStore = ins01Archive + "/confirmation"
	ins01ConfirmationView  = ins01ReviewRoot + "/archive"
)

type ins01DirectoryID struct{ dev, ino, mount uint64 }

func ins01Directory(fd int) (ins01DirectoryID, error) {
	var st unix.Stat_t
	var mt unix.Statx_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 || st.Ino == 0 || st.Nlink == 0 ||
		unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &mt) != nil || mt.Mask&unix.STATX_MNT_ID == 0 || mt.Mnt_id == 0 {
		return ins01DirectoryID{}, errINS01Peer
	}
	return ins01DirectoryID{st.Dev, st.Ino, mt.Mnt_id}, nil
}

func ins01ReviewDirectory(path string, kind uint32) (*os.File, ins01DirectoryID, error) {
	var zero ins01DirectoryID
	switch path {
	case ins01Archive, ins01ConfirmationStore, ins01ReviewRoot, ins01ConfirmationView:
	default:
		return nil, zero, errINS01Peer
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, zero, errINS01Peer
	}
	id, err := ins01Directory(fd)
	const private = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	var fs unix.Statfs_t
	if err != nil || unix.Fstatfs(fd, &fs) != nil || uint32(fs.Type) != kind || fs.Flags&private != private || fs.Flags&unix.MS_RDONLY != 0 {
		unix.Close(fd)
		return nil, zero, errINS01Peer
	}
	return os.NewFile(uintptr(fd), path), id, nil
}

func ins01ReviewNamed(path string, kind uint32, want ins01DirectoryID) bool {
	d, id, err := ins01ReviewDirectory(path, kind)
	return err == nil && d.Close() == nil && id == want
}

func ins01EmptyDirectory(dir *os.File) bool {
	names, err := dir.Readdirnames(-1)
	return err == nil && len(names) == 0
}

func (id ins01DirectoryID) childOf(root ins01DirectoryID) bool {
	return id.mount != 0 && id.mount == root.mount && id.dev == root.dev && id.ino != 0 && id.ino != root.ino
}

func (id ins01DirectoryID) mountedFrom(source, target ins01DirectoryID) bool {
	return id.dev == source.dev && id.ino == source.ino && source.dev != target.dev &&
		id.mount != 0 && id.mount != source.mount && id.mount != target.mount
}

// Identify the exact mount independently of the flag checks. A failure
// of those checks must still unwind a newly created, attributable bind.
func ins01MountedArchive(source, target ins01DirectoryID) (ins01DirectoryID, bool) {
	fd, err := unix.Openat2(unix.AT_FDCWD, ins01ConfirmationView, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return ins01DirectoryID{}, false
	}
	id, err := ins01Directory(fd)
	return id, unix.Close(fd) == nil && err == nil && id.mountedFrom(source, target)
}

func (h *ins01RollbackCustody) coordinate(ctx context.Context, digest string) (result error) {
	if h == nil || h.installed || h.link == nil || h.link.local == nil || h.link.local.public.Side != ins01Operator ||
		h.store == nil || h.review != digest || h.closed.Load() || h.opened.Load() || !h.reg.Valid() || !ins01ExpectedPin(digest) ||
		!ins01HealthActive(ctx) || os.Geteuid() != 0 || os.Getenv("SB_INS01_ACTION") != ins01LaunchAction ||
		os.Getenv("SB_INS01_OPERATOR") != "isolated-v1" {
		return errINS01Peer
	}
	root, archive, err := ins01ReviewDirectory(ins01Archive, unix.EXT4_SUPER_MAGIC)
	if err != nil {
		return errINS01Peer
	}
	defer root.Close()
	original, source, err := ins01ReviewDirectory(ins01ConfirmationStore, unix.EXT4_SUPER_MAGIC)
	if err != nil {
		return errINS01Peer
	}
	defer original.Close()
	review, private, err := ins01ReviewDirectory(ins01ReviewRoot, unix.TMPFS_MAGIC)
	if err != nil {
		return errINS01Peer
	}
	defer review.Close()
	if !source.childOf(archive) || source.dev == private.dev || !ins01EmptyDirectory(original) ||
		unix.Mkdirat(int(review.Fd()), "archive", 0700) != nil {
		return errINS01Peer
	}
	empty, target, err := ins01ReviewDirectory(ins01ConfirmationView, unix.TMPFS_MAGIC)
	if err != nil {
		return errINS01Peer
	}
	defer empty.Close()
	if !target.childOf(private) || !ins01EmptyDirectory(empty) || !ins01HealthActive(ctx) {
		return errINS01Peer
	}
	fdName := func(d *os.File) string { return "/proc/self/fd/" + strconv.Itoa(int(d.Fd())) }
	if unix.Mount(fdName(original), fdName(empty), "", unix.MS_BIND, "") != nil {
		return errINS01Peer
	}
	// Unmount only this exact successful bind. No force or lazy detach.
	id, ok := ins01MountedArchive(source, target)
	if !ok {
		return errINS01Peer
	}
	defer func() {
		current, ok := ins01MountedArchive(source, target)
		if !ok || id != current ||
			unix.Unmount(ins01ConfirmationView, unix.UMOUNT_NOFOLLOW) != nil ||
			!ins01ReviewNamed(ins01ConfirmationView, unix.TMPFS_MAGIC, target) ||
			!ins01ReviewNamed(ins01ReviewRoot, unix.TMPFS_MAGIC, private) ||
			unix.Unlinkat(int(review.Fd()), "archive", unix.AT_REMOVEDIR) != nil {
			result = errINS01Peer
		}
	}()
	intact := func() bool {
		return ins01HealthActive(ctx) && ins01ReviewNamed(ins01Archive, unix.EXT4_SUPER_MAGIC, archive) &&
			ins01ReviewNamed(ins01ReviewRoot, unix.TMPFS_MAGIC, private) &&
			ins01ReviewNamed(ins01ConfirmationStore, unix.EXT4_SUPER_MAGIC, source) &&
			ins01ReviewNamed(ins01ConfirmationView, unix.EXT4_SUPER_MAGIC, id)
	}
	if !intact() || ins01CoordinateCLI(ctx, digest) != nil || !intact() || original.Sync() != nil {
		return errINS01Peer
	}
	return nil
}
