package serviceinstall

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

const terminalStageName = "service-upgrade-stage"

// The caller retains both descriptors and excludes independent namespace
// changes. Staging is a private sibling of service-agent, never a child
// of the agent's writable directory or part of the journal inventory.
type terminalStage struct {
	data, dir *os.File
	root      upgradeJournalStamp
	inode     uint64
	mount     uint64
}

func pinTerminalStage(data, dir *os.File) (*terminalStage, error) {
	if data == nil || dir == nil || dir.Name() != filepath.Join(data.Name(), terminalStageName) {
		return nil, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(dir)
	root, err := lockedUpgradeDataStamp(data)
	var st unix.Stat_t
	var mount unix.Statx_t
	if err != nil || unix.Fstat(int(dir.Fd()), &st) != nil || st.Ino == root.Ino ||
		unix.Statx(int(data.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &mount) != nil ||
		mount.Mask&unix.STATX_MNT_ID == 0 || mount.Mnt_id == 0 {
		return nil, ErrRecoveryRequired
	}
	s := &terminalStage{data: data, dir: dir, root: root, inode: st.Ino, mount: mount.Mnt_id}
	if !s.intact() {
		return nil, ErrRecoveryRequired
	}
	return s, nil
}

// The directory's ctime may advance between mutations, never during a
// single inventory. Use a fresh directory offset on every comparison.
func (s *terminalStage) intact(names ...string) bool {
	if s == nil || s.dir == nil || s.data == nil || len(names) > 2 {
		return false
	}
	defer runtime.KeepAlive(s)
	for _, name := range names {
		if name != "marker" && name != "ack" {
			return false
		}
	}
	root, err := lockedUpgradeDataStamp(s.data)
	if err != nil || root != s.root {
		return false
	}
	var held unix.Stat_t
	var mount unix.Statx_t
	fd := int(s.dir.Fd())
	if unix.Fstat(fd, &held) != nil || held.Mode != unix.S_IFDIR|0700 || held.Uid != 0 || held.Gid != 0 ||
		held.Ino != s.inode || uint64(held.Dev) != root.Dev || held.Nlink == 0 ||
		unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &mount) != nil ||
		mount.Mask&unix.STATX_MNT_ID == 0 || mount.Mnt_id != s.mount {
		return false
	}
	fresh, err := interruptedOpen(int(s.data.Fd()), terminalStageName, unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	dir := os.NewFile(uintptr(fresh), terminalStageName)
	defer dir.Close()
	actual, err := journalNames(dir, len(names))
	expected := slices.Clone(names)
	slices.Sort(expected)
	var named unix.Stat_t
	if err != nil || !slices.Equal(actual, expected) || unix.Fstat(fresh, &named) != nil ||
		interruptedStamp(named) != interruptedStamp(held) {
		return false
	}
	end, err := lockedUpgradeDataStamp(s.data)
	return err == nil && end == root
}

func (s *terminalStage) create(raw []byte, syncFile func(*os.File) error) (*os.File, error) {
	if _, ok := upgradegrant.ParseTerminal(raw); !ok {
		return nil, ErrRecoveryRequired
	}
	return s.stageMarker(raw, syncFile)
}

// The caller supplies a validated pending or completed marker and keeps
// the returned file pinned across publication. Leave uncertain creations
// in place for recovery.
func (s *terminalStage) stageMarker(raw []byte, syncFile func(*os.File) error) (*os.File, error) {
	if len(raw) == 0 || len(raw) > 16<<10 || syncFile == nil || !s.intact() {
		return nil, ErrRecoveryRequired
	}
	raw = bytes.Clone(raw)
	fd, err := unix.Openat2(int(s.dir.Fd()), "marker", &unix.OpenHow{
		Flags: unix.O_RDWR | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY,
		Mode:  0400, Resolve: drainResolve | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	file := os.NewFile(uintptr(fd), filepath.Join(s.dir.Name(), "marker"))
	n, err := file.Write(raw)
	if err != nil || n != len(raw) || unix.Fchown(fd, int(UID), int(GID)) != nil ||
		!terminalFileMatches(s.dir, "marker", file, raw) || syncFile(file) != nil || syncFile(s.dir) != nil ||
		!s.intact("marker") || !terminalFileMatches(s.dir, "marker", file, raw) {
		file.Close()
		return nil, ErrRecoveryRequired
	}
	return file, nil
}

// A rename can change ctime. Compare the named object with the descriptor
// retained across the move and require stable metadata around the read.
func terminalFileMatches(dir *os.File, name string, held *os.File, raw []byte) bool {
	if dir == nil || held == nil || len(raw) == 0 || len(raw) > 16<<10 {
		return false
	}
	switch name {
	case "marker", "ack", upgradeReportMarkerName, nodeHealthAckName:
	default:
		return false
	}
	defer runtime.KeepAlive(dir)
	defer runtime.KeepAlive(held)
	var st unix.Stat_t
	if unix.Fstat(int(held.Fd()), &st) != nil || st.Mode != unix.S_IFREG|0400 ||
		st.Uid != UID || st.Gid != GID || st.Nlink != 1 || st.Size != int64(len(raw)) {
		return false
	}
	matches := func() bool {
		var named, current unix.Stat_t
		return unix.Fstatat(int(dir.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW) == nil &&
			unix.Fstat(int(held.Fd()), &current) == nil && interruptedStamp(named) == interruptedStamp(st) &&
			interruptedStamp(current) == interruptedStamp(st) && current.Nlink == 1 &&
			current.Mode == st.Mode && current.Uid == UID && current.Gid == GID
	}
	if !matches() {
		return false
	}
	body := make([]byte, len(raw))
	n, err := held.ReadAt(body, 0)
	return err == nil && n == len(body) && bytes.Equal(body, raw) && matches()
}
