package serviceinstall

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Independently check the local system unit tree. This does not replace
// systemd's own loaded-state check or inspect other systemd search roots.
func checkUpgradeStartupDisk(observe func() error) (result error) {
	if filepath.Dir(TeardownWantsDir) != TeardownUnitDir {
		return ErrRecoveryRequired
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, TeardownUnitDir, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return ErrRecoveryRequired
	}
	root := os.NewFile(uintptr(fd), TeardownUnitDir)
	defer func() {
		if root.Close() != nil {
			result = ErrRecoveryRequired
		}
	}()
	return checkUpgradeStartupDiskAt(root, TeardownUnitDir, observe)
}

type upgradeStartupDependency struct {
	name  string
	dir   *os.File
	stamp upgradeJournalStamp
}

type upgradeStartupDiskPin struct {
	root         *os.File
	expected     string
	stamp        upgradeJournalStamp
	dependencies []upgradeStartupDependency
}

func checkUpgradeStartupDiskAt(root *os.File, expected string, observe func() error) (result error) {
	pin, err := pinUpgradeStartupDisk(root, expected)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer func() {
		if pin.close() != nil {
			result = ErrRecoveryRequired
		}
	}()
	// Retain the same directories across the manager query. Two clean
	// snapshots alone could miss a replaced or briefly enabled directory.
	if observe != nil && observe() != nil || !pin.intact() {
		return ErrRecoveryRequired
	}
	return nil
}

func pinUpgradeStartupDisk(root *os.File, expected string) (*upgradeStartupDiskPin, error) {
	if !rollbackRootMatches(root, expected) {
		return nil, ErrRecoveryRequired
	}
	var st unix.Stat_t
	if unix.Fstat(int(root.Fd()), &st) != nil || st.Uid != 0 || st.Gid != 0 || st.Nlink == 0 {
		return nil, ErrRecoveryRequired
	}
	p := &upgradeStartupDiskPin{root: root, expected: expected, stamp: interruptedStamp(st)}
	ready := false
	defer func() {
		if !ready {
			p.close()
		}
	}()
	// Use a fresh directory description, never the caller's current offset.
	fd, err := interruptedOpen(int(root.Fd()), ".", unix.O_DIRECTORY)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	listing := os.NewFile(uintptr(fd), expected)
	names, err := journalNames(listing, 1024)
	if listing.Close() != nil || err != nil {
		return nil, ErrRecoveryRequired
	}
	for _, name := range names {
		if upgradeStartupDropIn(name) {
			return nil, ErrRecoveryRequired
		}
		if !strings.HasSuffix(name, ".wants") && !strings.HasSuffix(name, ".requires") && !strings.HasSuffix(name, ".upholds") {
			continue
		}
		// Bound retained descriptors; do not recurse or inspect other roots.
		if len(p.dependencies) >= 64 {
			return nil, ErrRecoveryRequired
		}
		fd, err := interruptedOpen(int(root.Fd()), name, unix.O_DIRECTORY)
		if err != nil {
			return nil, ErrRecoveryRequired
		}
		d := upgradeStartupDependency{name: name, dir: os.NewFile(uintptr(fd), filepath.Join(expected, name))}
		var ok bool
		d.stamp, ok = d.observe(root)
		p.dependencies = append(p.dependencies, d)
		if !ok || !d.absent() {
			return nil, ErrRecoveryRequired
		}
	}
	if !p.intact() {
		return nil, ErrRecoveryRequired
	}
	ready = true
	return p, nil
}

func (d upgradeStartupDependency) observe(root *os.File) (upgradeJournalStamp, bool) {
	var held, named unix.Stat_t
	var a, b unix.Statx_t
	fd, parent := int(d.dir.Fd()), int(root.Fd())
	ok := unix.Fstat(fd, &held) == nil && unix.Fstatat(parent, d.name, &named, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		held.Mode&unix.S_IFMT == unix.S_IFDIR && held.Mode&0022 == 0 && held.Uid == 0 && held.Gid == 0 && held.Nlink != 0 &&
		named.Mode == held.Mode && named.Uid == held.Uid && named.Gid == held.Gid && interruptedStamp(named) == interruptedStamp(held) &&
		unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &a) == nil &&
		unix.Statx(parent, d.name, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &b) == nil &&
		a.Mask&unix.STATX_MNT_ID != 0 && b.Mask&unix.STATX_MNT_ID != 0 && a.Mnt_id != 0 && a.Mnt_id == b.Mnt_id
	return interruptedStamp(held), ok
}

func (d upgradeStartupDependency) absent() bool {
	for _, unit := range []string{nodeUnitName, helperUnitName} {
		var st unix.Stat_t
		// Every entry refuses, including a dangling or off-path symlink.
		if unix.Fstatat(int(d.dir.Fd()), unit, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return false
		}
	}
	return true
}

func (p *upgradeStartupDiskPin) intact() bool {
	var st unix.Stat_t
	if p == nil || !rollbackRootMatches(p.root, p.expected) || unix.Fstat(int(p.root.Fd()), &st) != nil || interruptedStamp(st) != p.stamp {
		return false
	}
	for _, d := range p.dependencies {
		before, ok := d.observe(p.root)
		if !ok || before != d.stamp || !d.absent() {
			return false
		}
		after, ok := d.observe(p.root)
		if !ok || after != d.stamp {
			return false
		}
	}
	return rollbackRootMatches(p.root, p.expected) && unix.Fstat(int(p.root.Fd()), &st) == nil && interruptedStamp(st) == p.stamp
}

func (p *upgradeStartupDiskPin) close() error {
	var result error
	for _, d := range p.dependencies {
		if d.dir.Close() != nil {
			result = ErrRecoveryRequired
		}
	}
	return result
}

// Exact, type-wide and dash-prefix drop-ins can affect these units even
// before systemd has reloaded them. Refuse their presence without parsing.
func upgradeStartupDropIn(name string) bool {
	for _, unit := range []string{nodeUnitName, helperUnitName} {
		suffix := filepath.Ext(unit)
		if name == unit+".d" || name == strings.TrimPrefix(suffix, ".")+".d" {
			return true
		}
		for i := 0; i < len(unit); i++ {
			if unit[i] == '-' && name == unit[:i+1]+suffix+".d" {
				return true
			}
		}
	}
	return false
}
