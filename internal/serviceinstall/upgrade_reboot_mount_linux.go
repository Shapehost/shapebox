package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strconv"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

type rebootDataMount struct {
	id, namespaceDevice, namespaceInode uint64
}

func (m rebootDataMount) valid() bool {
	return m.id != 0 && m.namespaceDevice != 0 && m.namespaceInode != 0
}

// Read the mount in the helper's namespace rather than the observer's. The
// proc root is a kernel link selected only by an already pinned process; DATA
// below it is opened without following links and must be the original XFS
// object. A pidfd plus repeated credentials, executable and namespace checks
// refuse a sample when an exit or a changed identity is observed. The caller
// retains service and namespace exclusion throughout both observations.
func observeRebootDataMount(ctx context.Context, p upgradeHelperProcess, installed Plan, boot string) (rebootDataMount, error) {
	var zero rebootDataMount
	path, original := installed.Config.Installer.DataDir, installed.Snapshot
	if upgradeReviewExpired(ctx) || !p.pinned() || p.digest != installed.Agent.SHA256 || !bootPattern.MatchString(boot) ||
		!filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || original.DataDir != path ||
		original.DataDevice == 0 || original.DataInode == 0 || !fsidentity.ValidUUID(original.FilesystemUUID) {
		return zero, ErrRecoveryRequired
	}
	pidfd, err := unix.PidfdOpen(p.pid, 0)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer unix.Close(pidfd)
	proc := "/proc/" + strconv.Itoa(p.pid)
	var fs unix.Statfs_t
	if unix.Statfs(proc, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return zero, ErrRecoveryRequired
	}
	current := func() bool {
		stat, e1 := boundedMemoryRead(proc + "/stat")
		status, e2 := boundedMemoryRead(proc + "/status")
		start, e3 := upgradeHelperStart(p.pid, stat, status)
		var executable unix.Stat_t
		n, pollErr := unix.Poll([]unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}, 0)
		return e1 == nil && e2 == nil && e3 == nil && start == p.start && unix.Stat(proc+"/exe", &executable) == nil &&
			interruptedStamp(executable) == p.executable && pollErr == nil && n == 0 && !upgradeReviewExpired(ctx)
	}
	read := func() (rebootDataMount, error) {
		var namespace unix.Stat_t
		if !current() || unix.Stat(proc+"/ns/mnt", &namespace) != nil {
			return zero, ErrRecoveryRequired
		}
		root, err := os.Open(proc + "/root")
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		defer root.Close()
		data, err := openDrainAt(root, path[1:], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		defer data.Close()
		var st, after unix.Stat_t
		var mount unix.Statx_t
		identity, err := fsidentity.ObserveFD(int(data.Fd()), original.DataDevice)
		if err != nil || identity.BootID != boot || identity.FilesystemUUID != original.FilesystemUUID ||
			unix.Fstat(int(data.Fd()), &st) != nil || st.Ino != original.DataInode || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 ||
			unix.Statx(int(data.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &mount) != nil || mount.Mask&unix.STATX_MNT_ID == 0 ||
			unix.Stat(proc+"/ns/mnt", &after) != nil || after.Dev != namespace.Dev || after.Ino != namespace.Ino || !current() {
			return zero, ErrRecoveryRequired
		}
		out := rebootDataMount{mount.Mnt_id, uint64(namespace.Dev), namespace.Ino}
		if !out.valid() {
			return zero, ErrRecoveryRequired
		}
		return out, nil
	}
	first, err := read()
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	second, err := read()
	if err != nil || first != second || !current() {
		return zero, ErrRecoveryRequired
	}
	return first, nil
}
