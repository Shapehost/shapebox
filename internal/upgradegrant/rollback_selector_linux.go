package upgradegrant

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const rollbackSelectorName = "shapebox-rollback.json"

var errRollbackSelector = errors.New("rollback selector unavailable")

// The root-owned selector persists across a service restart. It contains
// only reviewed public pins. Its presence never authorizes a heartbeat.
type RollbackSelector struct {
	policy       selectorPolicy
	directory    selectorDirectory
	file         selectorStamp
	registration RollbackHeartbeatRegistration
}

type selectorPolicy struct {
	path                    string
	owner, group, nodeGroup uint32
	clock                   func() time.Time
}

func installedSelectorPolicy() selectorPolicy {
	a := serviceAccounts()
	return selectorPolicy{"/etc", a.installerUID, a.installerGID, a.nodeGID, time.Now}
}

type selectorDirectory struct {
	dev, ino, mount uint64
	mode            uint32
}

type selectorStamp struct {
	dev, ino          uint64
	size              int64
	changed, modified unix.Timespec
}

func (p selectorPolicy) directory(fd int) (selectorDirectory, error) {
	var st unix.Stat_t
	var mount unix.Statx_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0022 != 0 || st.Uid != p.owner || st.Gid != p.group || st.Nlink == 0 || st.Ino == 0 ||
		unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &mount) != nil || mount.Mask&unix.STATX_MNT_ID == 0 || mount.Mnt_id == 0 {
		return selectorDirectory{}, errRollbackSelector
	}
	return selectorDirectory{uint64(st.Dev), st.Ino, mount.Mnt_id, st.Mode}, nil
}

func (p selectorPolicy) openDirectory() (int, selectorDirectory, error) {
	fd, err := unix.Open(p.path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, selectorDirectory{}, errRollbackSelector
	}
	d, err := p.directory(fd)
	if err != nil {
		unix.Close(fd)
		return -1, selectorDirectory{}, err
	}
	return fd, d, nil
}

func (p selectorPolicy) sameDirectory(fd int, want selectorDirectory) bool {
	d, err := p.directory(fd)
	if err != nil || d != want {
		return false
	}
	named, actual, err := p.openDirectory()
	if err != nil {
		return false
	}
	defer unix.Close(named)
	return actual == want
}

func (p selectorPolicy) stamp(st unix.Stat_t, d selectorDirectory) (selectorStamp, error) {
	if st.Mode != unix.S_IFREG|0440 || st.Uid != p.owner || st.Gid != p.nodeGroup || st.Nlink != 1 || st.Ino == 0 || uint64(st.Dev) != d.dev || st.Size <= 0 || st.Size > publicationLimit {
		return selectorStamp{}, errRollbackSelector
	}
	return selectorStamp{uint64(st.Dev), st.Ino, st.Size, st.Ctim, st.Mtim}, nil
}

func (p selectorPolicy) fileStamp(fd int, d selectorDirectory) (selectorStamp, error) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return selectorStamp{}, errRollbackSelector
	}
	return p.stamp(st, d)
}

func openSelectorFile(dir int, flags uint64, mode uint64) (int, error) {
	if flags&unix.O_PATH == 0 {
		flags |= unix.O_NONBLOCK | unix.O_NOCTTY
	}
	return unix.Openat2(dir, rollbackSelectorName, &unix.OpenHow{
		Flags: flags | unix.O_NOFOLLOW | unix.O_CLOEXEC, Mode: mode,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
}

func selectorBytes(r RollbackHeartbeatRegistration, now time.Time) ([]byte, error) {
	if !r.Valid() || now.Before(r.RollbackIntent) || !now.Before(r.Expires) {
		return nil, errRollbackSelector
	}
	r.Intent, r.RollbackIntent, r.Expires = r.Intent.UTC(), r.RollbackIntent.UTC(), r.Expires.UTC()
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > publicationLimit {
		return nil, errRollbackSelector
	}
	return raw, nil
}

// ReadRollbackSelector returns (nil, nil) only on confirmed absence.
// Any error, including a partial publication or expired hold, requires
// recovery. Never select ordinary startup after such an error.
func ReadRollbackSelector() (*RollbackSelector, error) {
	return installedSelectorPolicy().read()
}

func (p selectorPolicy) read() (*RollbackSelector, error) {
	dir, d, err := p.openDirectory()
	if err != nil {
		return nil, errRollbackSelector
	}
	defer unix.Close(dir)
	var listed unix.Stat_t
	err = unix.Fstatat(dir, rollbackSelectorName, &listed, unix.AT_SYMLINK_NOFOLLOW)
	if err == unix.ENOENT {
		if p.sameDirectory(dir, d) && unix.Fstatat(dir, rollbackSelectorName, &listed, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT && p.sameDirectory(dir, d) {
			return nil, nil
		}
		return nil, errRollbackSelector
	}
	if err != nil {
		return nil, errRollbackSelector
	}
	want, err := p.stamp(listed, d)
	if err != nil {
		return nil, errRollbackSelector
	}
	fd, err := openSelectorFile(dir, unix.O_RDONLY, 0)
	if err != nil {
		return nil, errRollbackSelector
	}
	defer unix.Close(fd)
	if opened, e := p.fileStamp(fd, d); e != nil || opened != want {
		return nil, errRollbackSelector
	}
	var buf [publicationLimit + 1]byte
	n, err := unix.Read(fd, buf[:])
	var r RollbackHeartbeatRegistration
	if err != nil || int64(n) != want.size || json.Unmarshal(buf[:n], &r) != nil {
		return nil, errRollbackSelector
	}
	named, err := openSelectorFile(dir, unix.O_PATH, 0)
	if err != nil {
		return nil, errRollbackSelector
	}
	defer unix.Close(named)
	if end, e := p.fileStamp(fd, d); e != nil || end != want {
		return nil, errRollbackSelector
	}
	if path, e := p.fileStamp(named, d); e != nil || path != want || !p.sameDirectory(dir, d) {
		return nil, errRollbackSelector
	}
	// A restart cannot renew the 180-second ceiling. The installer and agent
	// also enforce their own monotonic deadlines for the live exchange.
	now := p.clock()
	changed := time.Unix(int64(want.changed.Sec), int64(want.changed.Nsec))
	raw, err := selectorBytes(r, now)
	if err != nil || !bytes.Equal(buf[:n], raw) || now.Before(changed) || !now.Before(changed.Add(180*time.Second)) {
		return nil, errRollbackSelector
	}
	return &RollbackSelector{p, d, want, r}, nil
}

func (s *RollbackSelector) Registration() RollbackHeartbeatRegistration {
	if s == nil {
		return RollbackHeartbeatRegistration{}
	}
	return s.registration
}

func (s *RollbackSelector) Intact() bool {
	if s == nil || s.policy.clock == nil {
		return false
	}
	next, err := s.policy.read()
	return err == nil && next != nil && next.directory == s.directory && next.file == s.file && next.registration == s.registration
}

// PublishRollbackSelector creates /etc/shapebox-rollback.json exclusively
// under service exclusion, before dispatch. Uncertain writes are retained
// for recovery. Never replace a selector left by an earlier attempt.
func PublishRollbackSelector(r RollbackHeartbeatRegistration) (*RollbackSelector, error) {
	return installedSelectorPolicy().publish(r, unix.Fsync)
}

func (p selectorPolicy) publish(r RollbackHeartbeatRegistration, syncFile func(int) error) (*RollbackSelector, error) {
	if os.Geteuid() != int(p.owner) || os.Getegid() != int(p.group) || syncFile == nil {
		return nil, errRollbackSelector
	}
	raw, err := selectorBytes(r, p.clock())
	if err != nil {
		return nil, errRollbackSelector
	}
	dir, d, err := p.openDirectory()
	if err != nil {
		return nil, errRollbackSelector
	}
	defer unix.Close(dir)
	fd, err := openSelectorFile(dir, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0600)
	if err != nil {
		return nil, errRollbackSelector
	}
	n, writeErr := unix.Write(fd, raw)
	if writeErr != nil || n != len(raw) || unix.Fchown(fd, int(p.owner), int(p.nodeGroup)) != nil || unix.Fchmod(fd, 0440) != nil || syncFile(fd) != nil {
		unix.Close(fd)
		return nil, errRollbackSelector
	}
	stamp, err := p.fileStamp(fd, d)
	if unix.Close(fd) != nil || err != nil || syncFile(dir) != nil || !p.sameDirectory(dir, d) {
		return nil, errRollbackSelector
	}
	s, err := p.read()
	if err != nil || s == nil || s.directory != d || s.file != stamp {
		return nil, errRollbackSelector
	}
	confirmed, err := selectorBytes(s.registration, p.clock())
	if err != nil || !bytes.Equal(raw, confirmed) {
		return nil, errRollbackSelector
	}
	return s, nil
}

// Retire removes only the live selector for a successful rollback. The
// installer must hold exclusive control of the root-owned directory and
// service transaction throughout, having independently verified the restart,
// control-plane confirmation and durable terminal receipt. An error after
// unlink means durability is uncertain. Enter recovery without retrying.
func (s *RollbackSelector) Retire(receipt RollbackReceipt) error {
	return s.retire(receipt, unix.Fsync)
}

func (s *RollbackSelector) retire(receipt RollbackReceipt, syncDir func(int) error) error {
	if s == nil || s.policy.clock == nil || syncDir == nil || os.Geteuid() != int(s.policy.owner) ||
		os.Getegid() != int(s.policy.group) || !receipt.Valid() {
		return errRollbackSelector
	}
	r, e := s.registration, receipt.Evidence
	if receipt.Binding != r.Binding || receipt.LastStageSHA256 != r.RollbackIntentSHA256 ||
		e.FromGenerationSHA256 != r.SourceGeneration || e.ToGenerationSHA256 != r.Generation ||
		!e.StageTimes[0].Equal(r.Intent) || !e.StageTimes[len(e.StageTimes)-1].Equal(r.RollbackIntent) ||
		!receipt.VerifiedAt.Before(r.Expires) || receipt.VerifiedAt.After(s.policy.clock()) {
		return errRollbackSelector
	}
	dir, d, err := s.policy.openDirectory()
	if err != nil {
		return errRollbackSelector
	}
	defer unix.Close(dir)
	if d != s.directory {
		return errRollbackSelector
	}
	fd, err := openSelectorFile(dir, unix.O_PATH, 0)
	if err != nil {
		return errRollbackSelector
	}
	defer unix.Close(fd)
	if !s.Intact() || !s.policy.sameDirectory(dir, d) {
		return errRollbackSelector
	}
	if stamp, err := s.policy.fileStamp(fd, d); err != nil || stamp != s.file {
		return errRollbackSelector
	}
	var st unix.Stat_t
	if unix.Fstatat(dir, rollbackSelectorName, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return errRollbackSelector
	}
	if named, err := s.policy.stamp(st, d); err != nil || named != s.file {
		return errRollbackSelector
	}
	if unix.Unlinkat(dir, rollbackSelectorName, 0) != nil || syncDir(dir) != nil ||
		unix.Fstat(fd, &st) != nil || st.Nlink != 0 || !s.policy.sameDirectory(dir, d) ||
		unix.Fstatat(dir, rollbackSelectorName, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return errRollbackSelector
	}
	return nil
}
