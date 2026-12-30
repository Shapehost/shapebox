package serviceinstall

import (
	"encoding/json"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
	"golang.org/x/sys/unix"
)

// The independent owner provisions a single empty file on persistent
// storage next to the lock. Never create it, truncate it, or use a
// per-plan name. A partial write consumes the slot just like a full one.
const upgradeOwnerAttemptName = "service-attempt.pending"
const ownerAttemptLimit = 8192

type ownerAttempt struct {
	stamp upgradeJournalStamp
	raw   string
}

// Scope fields come from the canonical proposal and observation. Record
// only the comparison digest for trust, never keys or operator credentials.
type ownerAttemptRecord struct {
	Version      int                    `json:"version"`
	Plan         string                 `json:"plan"`
	Observation  string                 `json:"observation"`
	Admission    string                 `json:"admission"`
	Node         string                 `json:"node"`
	Installation string                 `json:"installation"`
	Generation   string                 `json:"generation"`
	DataDir      string                 `json:"data_dir"`
	Data         installer.DataIdentity `json:"data"`
	Units        [3]string              `json:"units"`
	Forward      time.Time              `json:"forward"`
	Until        time.Time              `json:"until"`
	Directory    upgradeJournalStamp    `json:"directory"`
	Lock         upgradeJournalStamp    `json:"lock"`
	Slot         upgradeJournalStamp    `json:"slot"`
}

// Check the named inode before opening it for I/O. A zero-length
// expected value is exclusively for the unclaimed state.
func readOwnerAttempt(root *os.File, expected string) (upgradeJournalStamp, bool) {
	var zero upgradeJournalStamp
	if root == nil || len(expected) > ownerAttemptLimit {
		return zero, false
	}
	named, err := openOwnerFile(root, upgradeOwnerAttemptName, unix.O_PATH)
	if err != nil {
		return zero, false
	}
	defer unix.Close(named)
	stamp, ok := ownerFileStamp(named, int64(len(expected)))
	if !ok || expected == "" {
		return stamp, ok
	}
	fd, err := openOwnerFile(root, upgradeOwnerAttemptName, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
	if err != nil {
		return zero, false
	}
	defer unix.Close(fd)
	current, valid := ownerFileStamp(fd, stamp.Size)
	if !valid || current != stamp {
		return zero, false
	}
	buf := make([]byte, len(expected))
	n, err := unix.Pread(fd, buf, 0)
	after, valid := ownerFileStamp(fd, stamp.Size)
	return stamp, valid && after == stamp && err == nil && n == len(buf) && string(buf) == expected
}

// Reconstruct comparison bytes exclusively from the independently retained
// pre-launch scope and pins. Never derive them by parsing the occupied slot.
func (s upgradeLaunchScope) ownerRecord(trust string, dir, lock, empty upgradeJournalStamp) []byte {
	if s.intent != (writerIntentPermit{}) && s.intent.slot != intentSlotDigest(dir, lock, empty) {
		return nil
	}
	ticket := s.admissionTicket(trust)
	if len(ticket) == 0 || s.data.BootID != s.boot || !validHash(s.installation) || !validHash(s.generation) {
		return nil
	}
	raw, err := json.Marshal(ownerAttemptRecord{
		Version: 1, Plan: s.reviewed, Observation: s.observation, Admission: hash(ticket),
		Node: s.node, Installation: s.installation, Generation: s.generation, DataDir: s.dataDir,
		Data: s.data, Units: s.units, Forward: s.forward, Until: s.until, Directory: dir, Lock: lock, Slot: empty,
	})
	if err != nil || len(raw) > ownerAttemptLimit {
		return nil
	}
	return raw
}

// Keep the same lock order as intact. There is no child to reap during
// these syncs. Never call the external owner while holding the lease mutex.
func (l *installedLifetime) reserveLaunch(trust string) error {
	if l == nil || l.lease == nil || l.intact(l.forward) != nil {
		return ErrRecoveryRequired
	}
	l.mu.Lock()
	p := l.lease
	p.mu.Lock()
	ok := p.reserveLocked(l, trust, (*os.File).Sync)
	p.mu.Unlock()
	l.mu.Unlock()
	if !ok {
		l.cancel()
		return ErrRecoveryRequired
	}
	return l.intact(l.forward)
}

func (p *upgradeOwnerLease) reserveLocked(l *installedLifetime, trust string, syncFile func(*os.File) error) bool {
	if l == nil || p.self != p || p.active != l || l.lease != p || l.started || l.running ||
		p.scope != l.scope || p.attempt.raw != "" || !p.intactLocked() || upgradeReviewExpired(l.forward) {
		return false
	}
	p.failed = true
	raw := l.scope.ownerRecord(trust, p.dir, p.file, p.attempt.stamp)
	if len(raw) == 0 || syncFile == nil {
		return false
	}
	fd, err := openOwnerFile(p.root, upgradeOwnerAttemptName, unix.O_WRONLY|unix.O_APPEND|unix.O_NONBLOCK|unix.O_NOCTTY)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), upgradeOwnerAttemptName)
	var fs unix.Statfs_t
	before, valid := ownerFileStamp(fd, 0)
	if !valid || before != p.attempt.stamp || unix.Fstatfs(fd, &fs) != nil ||
		uint32(fs.Type) == unix.TMPFS_MAGIC || uint32(fs.Type) == unix.RAMFS_MAGIC || upgradeReviewExpired(l.forward) {
		f.Close()
		return false
	}
	n, err := f.Write(raw)
	stamp, valid := ownerFileStamp(fd, int64(len(raw)))
	written := err == nil && n == len(raw) && valid && syncFile(f) == nil && syncFile(p.root) == nil
	if f.Close() != nil || !written || upgradeReviewExpired(l.forward) {
		return false
	}
	p.attempt = ownerAttempt{stamp: stamp, raw: string(raw)}
	p.failed = false
	return p.intactLocked()
}
