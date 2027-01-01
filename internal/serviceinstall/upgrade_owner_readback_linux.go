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
func (r occupiedUpgradeReview) review(ctx context.Context, opt *os.File, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, observation string, a upgradeIntentArchive) (upgradeDisposition, bool, error) {
	out, err := r.inspect(ctx, opt, w, s, prior, rows, observation, a, nil)
	return out.disposition, out.present, err
}

// A rollback intent requires a different diagnosis. Only identify files
// still matching the target. Do not infer restored health or grant a retry.
func (r occupiedUpgradeReview) reviewRollback(ctx context.Context, opt, cgroups, units, config *os.File, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, observation string, a upgradeIntentArchive) (map[string]bool, error) {
	rollback := occupiedRollback{cgroups, units, config, stoppedRollbackServices(cgroups)}
	out, err := r.inspect(ctx, opt, w, s, prior, rows, observation, a, &rollback)
	return out.replacements, err
}

type occupiedRollback struct {
	cgroups, units, config *os.File
	services               rollbackServices
}

// The zero value always means unknown. A failed final lock check must
// discard every result, including a complete map of file comparisons.
type occupiedReadback struct {
	disposition  upgradeDisposition
	present      bool
	replacements map[string]bool
}

// A separately authorized intent can account only for the initial
// record and an absent target. Later records, an installed target or a
// rollback require a different authority. Never classify them under a
// narrower permission even if the historical signatures verify.
func (s upgradeLaunchScope) allowsReadback(d upgradeDisposition, present bool) bool {
	if s.intent != (writerIntentPermit{}) {
		return d == upgradeInspectStaging && !present
	}
	switch d {
	case upgradeInspectStaging, upgradeInspectAdmission, upgradeInspectBackups, upgradeRetainStateRisk, upgradeRetainReopened:
		return true
	}
	return false
}

func (r occupiedUpgradeReview) inspect(ctx context.Context, opt *os.File, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, observation string, a upgradeIntentArchive, rollback *occupiedRollback) (occupiedReadback, error) {
	return r.inspectOutcome(ctx, opt, w, s, prior, rows, observation, a, rollback, nil, nil)
}

func (r occupiedUpgradeReview) inspectOutcome(ctx context.Context, opt *os.File, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, observation string, a upgradeIntentArchive, rollback *occupiedRollback, completed *occupiedCompletion, unverified *occupiedUnverified) (result occupiedReadback, err error) {
	return r.inspectBound(ctx, opt, w, s, prior, rows, observation, a, rollback, completed, unverified, nil)
}

func (r occupiedUpgradeReview) inspectBound(ctx context.Context, opt *os.File, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, observation string, a upgradeIntentArchive, rollback *occupiedRollback, completed *occupiedCompletion, unverified *occupiedUnverified, swapped *swappedComparison) (result occupiedReadback, err error) {
	refuse := func() (occupiedReadback, error) {
		return occupiedReadback{}, ErrRecoveryRequired
	}
	scope := r.scope
	if scope.intent != (writerIntentPermit{}) && (completed != nil || rollback != nil || unverified != nil || swapped != nil) {
		return refuse()
	}
	if upgradeReviewExpired(ctx) || r.check == nil || r.lost == nil || r.root == nil ||
		completed == nil && opt == nil || completed != nil && (opt != nil || rollback != nil) ||
		swapped != nil && (completed != nil || rollback != nil || unverified != nil || opt != swapped.in.roots.opt || r.pin.occupied == nil) ||
		unverified != nil && (completed != nil || rollback != nil || !unverified.valid()) ||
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
	var stopped occupiedRollback
	var failure occupiedUnverified
	if rollback != nil {
		stopped = *rollback
	}
	if unverified != nil {
		failure = *unverified
	}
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
			return !upgradeReviewExpired(ctx) && (swapped == nil || r.pin.occupied.Load())
		}
	}
	if !live() || r.check(ctx) != nil || !live() || !a.separate(scope, r.root) || rootPath(scope.dataDir, true) != nil {
		return refuse()
	}
	fd, openErr := lockUpgradeServiceOwner(r.root, r.pin)
	if openErr != nil {
		return refuse()
	}
	defer func() {
		if unix.Close(fd) != nil || !live() {
			result, err = refuse()
		}
	}()
	var fs unix.Statfs_t
	if !live() || unix.Fstatfs(fd, &fs) != nil || uint32(fs.Type) == unix.TMPFS_MAGIC || uint32(fs.Type) == unix.RAMFS_MAGIC {
		return refuse()
	}
	stamp, matches := readOwnerAttempt(r.root, string(raw))
	if !matches || stamp.Dev != r.pin.empty.Dev || stamp.Ino != r.pin.empty.Ino {
		return refuse()
	}
	slot := ownerAttempt{stamp: stamp, raw: string(raw)}
	intact := func() bool {
		return live() && ownerSlotIntact(r.root, fd, r.pin.dir, r.pin.file, slot) && live()
	}
	a.owner = slot.commitment()
	if a.owner == "" || !intact() || swapped != nil && slot != swapped.slot {
		return refuse()
	}
	data, lockErr := lockData(scope.dataDir)
	if lockErr != nil {
		return refuse()
	}
	defer func() {
		ok := intact()
		if data.Close() != nil || !ok {
			result, err = refuse()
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
	if swapped != nil {
		if swapped.compare(ctx, data, scope, observation, admission, a, intact) != nil {
			return refuse()
		}
		return occupiedReadback{}, nil
	}
	if completed != nil {
		if completed.compare(ctx, data, w, s, prior, rows, observation, admission, a, scope.forward, intact) != nil {
			return refuse()
		}
		return occupiedReadback{}, nil
	}
	if rollback == nil && unverified == nil {
		d, present, err := w.reviewReservedReleasesLocked(ctx, data, opt, s, prior, rows, scope.reviewed, observation, admission, a)
		if err != nil || !scope.allowsReadback(d, present) {
			return refuse()
		}
		return occupiedReadback{disposition: d, present: present}, nil
	}
	reservation, err := a.reservation(ctx, data, observation, admission)
	if err != nil || reservation.confirm == nil || !intact() {
		return refuse()
	}
	// Derive the only admissible backup directory from the independent
	// launch scope and locked DATA, never from an interrupted record.
	roots := observationRoots{opt: opt, units: stopped.units, config: stopped.config}
	if unverified != nil {
		roots.units, roots.config = failure.units, failure.config
	}
	if !roots.intact() {
		return refuse()
	}
	files, err := roots.openForms(data, scope.reviewed, scope.units[2] != "")
	if err != nil {
		return refuse()
	}
	if unverified != nil {
		err := failure.compare(ctx, data, roots, files, w, s, prior, rows, scope, reservation, intact)
		if files.backups.Close() != nil || err != nil || !roots.intact() || !intact() {
			return refuse()
		}
		return occupiedReadback{}, nil
	}
	services := stopped.services
	services.confirmReservation = reservation.confirm
	forms, err := services.reviewLocked(ctx, w, data, opt, stopped.cgroups, s, prior, rows, scope.reviewed, reservation.historical, files)
	if files.backups.Close() != nil || err != nil || len(forms) == 0 || !roots.intact() {
		return refuse()
	}
	return occupiedReadback{replacements: forms}, nil
}
