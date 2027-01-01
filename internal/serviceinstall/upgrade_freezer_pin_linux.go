package serviceinstall

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// The caller keeps root open, verifies the unified cgroup mount and holds
// exclusive freezer authority. Descriptor identity alone grants no authority.
type upgradeFreezerPin struct {
	root                 *os.File
	device, inode        uint64
	gid                  uint32
	dir, control, events int
}

func pinUpgradeFreezer(root *os.File, device, inode uint64) (*upgradeFreezerPin, error) {
	return openUpgradeFreezer(root, device, inode, true)
}

// Observation alone needs no writable descriptor.
func openUpgradeFreezer(root *os.File, device, inode uint64, writable bool) (*upgradeFreezerPin, error) {
	if root == nil || device == 0 || inode == 0 {
		return nil, ErrRecoveryRequired
	}
	p := &upgradeFreezerPin{root: root, device: device, inode: inode, dir: -1, control: -1, events: -1}
	var err error
	p.dir, err = interruptedOpen(int(root.Fd()), helperMemoryCgroup[1:], unix.O_DIRECTORY)
	var st unix.Stat_t
	if err != nil || unix.Fstat(p.dir, &st) != nil || !upgradeGroupDir(st, device, true) || st.Ino != inode {
		p.close()
		return nil, ErrRecoveryRequired
	}
	p.gid = st.Gid
	access := unix.O_RDONLY
	if writable {
		access = unix.O_RDWR
	}
	p.control, err = interruptedOpen(p.dir, "cgroup.freeze", access)
	if err == nil {
		p.events, err = interruptedOpen(p.dir, "cgroup.events", unix.O_RDONLY)
	}
	if err != nil || !p.intact() {
		p.close()
		return nil, ErrRecoveryRequired
	}
	return p, nil
}

func (p *upgradeFreezerPin) close() {
	if p == nil || p.root == nil {
		return
	}
	for _, fd := range []int{p.events, p.control, p.dir} {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
	p.root = nil
}

func (p *upgradeFreezerPin) group(fd int) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && upgradeGroupDir(st, p.device, true) && st.Gid == p.gid && st.Ino == p.inode
}

// Both the freeze request and its acknowledgement must remain under
// root control, including when a stopped-service review only reads them.
func trustedFreezerFile(st unix.Stat_t) bool {
	return trustedFreezerSample(st, 0)
}

func trustedFreezerSample(st unix.Stat_t, gid uint32) bool {
	return (gid == 0 || gid == GID) && st.Ino != 0 && st.Mode&unix.S_IFMT == unix.S_IFREG &&
		st.Uid == 0 && st.Gid == gid && st.Nlink == 1 && st.Mode&0022 == 0
}

func (p *upgradeFreezerPin) intact() bool {
	if p == nil || p.root == nil || !p.group(p.dir) {
		return false
	}
	defer runtime.KeepAlive(p.root)
	dir, err := interruptedOpen(int(p.root.Fd()), helperMemoryCgroup[1:], unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	defer unix.Close(dir)
	if !p.group(dir) {
		return false
	}
	same := func(fd int, name string) bool {
		named, err := interruptedOpen(dir, name, unix.O_RDONLY)
		if err != nil {
			return false
		}
		defer unix.Close(named)
		var a, b unix.Stat_t
		return unix.Fstat(fd, &a) == nil && unix.Fstat(named, &b) == nil &&
			uint64(a.Dev) == p.device && trustedFreezerFile(a) &&
			a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink
	}
	return same(p.control, "cgroup.freeze") && same(p.events, "cgroup.events")
}

// Keep the request and event separate while the kernel converges. Read
// each pseudo-file once with room for an unexpected trailing byte.
func (p *upgradeFreezerPin) state() (request, frozen bool, err error) {
	if !p.intact() {
		return false, false, ErrRecoveryRequired
	}
	var control [3]byte
	n, err := unix.Pread(p.control, control[:], 0)
	if err != nil || n != 2 || control[1] != '\n' || (control[0] != '0' && control[0] != '1') {
		return false, false, ErrRecoveryRequired
	}
	const thawed = "populated 1\nfrozen 0\n"
	const stopped = "populated 1\nfrozen 1\n"
	var events [len(thawed) + 1]byte
	n, err = unix.Pread(p.events, events[:], 0)
	if err != nil || n != len(thawed) || !p.intact() {
		return false, false, ErrRecoveryRequired
	}
	switch string(events[:n]) {
	case thawed:
		return control[0] == '1', false, nil
	case stopped:
		return control[0] == '1', true, nil
	default:
		return false, false, ErrRecoveryRequired
	}
}

// An error can follow an effective request. Never retry a write here.
func (p *upgradeFreezerPin) write(freeze bool) error {
	if !p.intact() {
		return ErrRecoveryRequired
	}
	b := []byte{'0'}
	if freeze {
		b[0] = '1'
	}
	n, err := unix.Pwrite(p.control, b, 0)
	if err != nil || n != 1 || !p.intact() {
		return ErrRecoveryRequired
	}
	return nil
}
