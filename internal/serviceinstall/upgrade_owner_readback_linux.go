package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// The on-disk record identifies the original empty slot. Also bind the
// occupied stamp observed at the synced append, including its change time.
func (a ownerAttempt) commitment() string {
	if len(a.raw) == 0 || len(a.raw) > ownerAttemptLimit || a.stamp.Size != int64(len(a.raw)) || a.stamp.Ino == 0 {
		return ""
	}
	id, err := json.Marshal(a.stamp)
	if err != nil {
		return ""
	}
	return hash([]byte("shapebox/upgrade-owner-slot/v1\x00" + hash(id) + hash([]byte(a.raw))))
}

// Only the running supervisor can publish this binding. Copy the claim
// under the lease mutex, then leave the monitor free during custody I/O.
func (l *installedLifetime) retainOwnedIntent(ctx context.Context, a upgradeIntentArchive, admission string, at time.Time, historical string) error {
	if l == nil || l.lease == nil || l.intact(ctx) != nil || !a.provisioned(l.scope, l.lease.root) {
		return ErrRecoveryRequired
	}
	p := l.lease
	p.mu.Lock()
	slot := p.attempt
	valid := p.active == l && p.scope == l.scope && p.intactLocked()
	p.mu.Unlock()
	var record ownerAttemptRecord
	if !valid || !canonicalUpgradeRecord(slot.raw, &record) || record.Admission != admission ||
		record.Plan != l.scope.reviewed || record.Observation != l.scope.observation {
		return ErrRecoveryRequired
	}
	a.owner = slot.commitment()
	if a.owner == "" || a.retain(ctx, l.scope, admission, at, historical, (*os.File).Sync) != nil ||
		l.intact(ctx) != nil || !rollbackRootMatches(a.dir, a.dir.Name()) {
		return ErrRecoveryRequired
	}
	return nil
}

// Independently provision the original pre-launch pins, scope and trust.
// The owner must exclude service and namespace changes for this new review
// and close lost irrevocably on any break. Never restore the launch latch.
type occupiedUpgradeReview struct {
	root  *os.File
	pin   upgradeOwnerPin
	scope upgradeLaunchScope
	trust string
	lost  <-chan struct{}
	check func(context.Context) error
}

// Read-only same-boot diagnosis after supervisor loss. Take the owner
// lock before DATA. Neither a free flock nor an elapsed launch deadline
// authorizes settling the slot, restarting services or reusing the grant.
func (r occupiedUpgradeReview) review(ctx context.Context, opt *os.File, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, observation string, a upgradeIntentArchive) (result upgradeDisposition, present bool, err error) {
	refuse := func() (upgradeDisposition, bool, error) {
		return upgradeRetainUnknown, false, ErrRecoveryRequired
	}
	scope := r.scope
	if upgradeReviewExpired(ctx) || r.check == nil || r.lost == nil || r.root == nil || opt == nil ||
		len(w.Key) != ed25519.PublicKeySize || !s.boundedPins() || rows == nil || len(rows) > 1024 ||
		s.NodeID != scope.node || len(observation) > 128<<10 || hash([]byte(observation)) != scope.observation ||
		!scope.until.Equal(scope.forward.Add(upgradeCleanupGrace)) || r.pin.empty.Size != 0 {
		return refuse()
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, ok := supervisorDeadline(ctx, scope.reviewed, scope.boot); !ok {
		return refuse()
	}
	raw := scope.ownerRecord(r.trust, r.pin.dir, r.pin.file, r.pin.empty)
	if len(raw) == 0 {
		return refuse()
	}
	// The first owner callback can change the supplied public inputs.
	w.Key, s, rows = slices.Clone(w.Key), s.clonePins(), slices.Clone(rows)
	go func() {
		select {
		case <-ctx.Done():
		case <-r.lost:
			cancel()
		}
	}()
	live := func() bool {
		select {
		case <-r.lost:
			return false
		default:
			return !upgradeReviewExpired(ctx)
		}
	}
	if !live() || r.check(ctx) != nil || !live() || !a.separate(scope, r.root) || rootPath(scope.dataDir, true) != nil {
		return refuse()
	}
	dir, ok := ownerDirectoryStamp(r.root)
	if !ok || dir != r.pin.dir {
		return refuse()
	}
	fd, openErr := openOwnerFile(r.root, upgradeOwnerLockName, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
	if openErr != nil {
		return refuse()
	}
	defer func() {
		if unix.Close(fd) != nil || !live() {
			result, present, err = refuse()
		}
	}()
	lock, ok := ownerFileStamp(fd, 0)
	var fs unix.Statfs_t
	if !ok || lock != r.pin.file || unix.Fstatfs(fd, &fs) != nil || uint32(fs.Type) == unix.TMPFS_MAGIC ||
		uint32(fs.Type) == unix.RAMFS_MAGIC || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return refuse()
	}
	stamp, matches := readOwnerAttempt(r.root, string(raw))
	if !matches || stamp.Dev != r.pin.empty.Dev || stamp.Ino != r.pin.empty.Ino {
		return refuse()
	}
	slot := ownerAttempt{stamp: stamp, raw: string(raw)}
	intact := func() bool {
		return live() && ownerSlotIntact(r.root, fd, dir, lock, slot) && live()
	}
	a.owner = slot.commitment()
	if a.owner == "" || !intact() {
		return refuse()
	}
	data, lockErr := lockData(scope.dataDir)
	if lockErr != nil {
		return refuse()
	}
	defer func() {
		ok := intact()
		if data.Close() != nil || !ok {
			result, present, err = refuse()
		}
	}()
	root, statErr := lockedUpgradeDataStamp(data)
	if statErr != nil || root.Dev != scope.data.DataDevice || root.Ino != scope.data.DataInode || !intact() {
		return refuse()
	}
	// Check exclusion before each independent challenge, leaving the
	// archive, DATA, releases and journal rechecks after the last callback.
	open := a.pin.Open
	a.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
		if !intact() || r.check(step) != nil || !intact() || upgradeReviewExpired(step) {
			return nil, ErrRecoveryRequired
		}
		return open(step)
	}
	admission := hash(scope.admissionTicket(r.trust))
	return w.reviewReservedReleasesLocked(ctx, data, opt, s, prior, rows, scope.reviewed, observation, admission, a)
}
