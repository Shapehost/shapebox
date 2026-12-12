package fsidentity

import (
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"strings"
	"unsafe"
)

// XFS_IOC_FSGEOMETRY v5, Linux >=5.1. The 16-byte UUID starts at
// offset 64 of the 256-byte xfs_fsop_geom. FS_IOC_GETFSUUID requires 6.10.
func XFSUUID(fd int) (string, error) {
	var geometry [256]byte
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), 0x8100587e, uintptr(unsafe.Pointer(&geometry))); e != 0 {
		return "", e
	}
	u := geometry[64:80]
	id := fmt.Sprintf("%x-%x-%x-%x-%x", u[:4], u[4:6], u[6:8], u[8:10], u[10:])
	if !ValidUUID(id) {
		return "", errors.New("filesystem has no UUID")
	}
	return id, nil
}

// ObserveFD never searches by UUID. Unsupported filesystems retain the
// strict device comparison. A failed XFS observation cannot fall back.
func ObserveFD(fd int, device uint64) (Stamp, error) {
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || uint64(st.Dev) != device || unix.Fstatfs(fd, &fs) != nil {
		return Stamp{}, unix.ESTALE
	}
	if fs.Type != unix.XFS_SUPER_MAGIC {
		return Stamp{}, nil
	}
	u, e := XFSUUID(fd)
	if e != nil {
		return Stamp{}, e
	}
	b, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return Stamp{}, e
	}
	stamp := Stamp{BootID: strings.TrimSpace(string(b)), FilesystemUUID: u}
	if !stamp.Valid() {
		return Stamp{}, unix.EINVAL
	}
	return stamp, nil
}

func ObservePath(path string, device, inode uint64) (Stamp, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return Stamp{}, e
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Ino != inode {
		return Stamp{}, unix.ESTALE
	}
	return ObserveFD(fd, device)
}
