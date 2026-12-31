package serviceinstall

import (
	"context"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

// All cooperating launchers on a host must use the same independently
// provisioned directory and file. Neither name is selected by a proposal.
// This lease cannot exclude direct systemd, namespace or freezer operations.
const upgradeOwnerLockName = "service-owner.lock"

type upgradeOwnerLease struct {
	self     *upgradeOwnerLease
	grant    *upgradeLaunchGrant
	owner    context.Context
	lost     <-chan struct{}
	root     *os.File
	dir      upgradeJournalStamp
	file     upgradeJournalStamp
	scope    upgradeLaunchScope
	attempt  ownerAttempt
	until    time.Time
	mu       sync.Mutex
	held     *os.File
	active   *installedLifetime
	failed   bool
	occupied *atomic.Bool
}

func ownerDirectoryStamp(root *os.File) (upgradeJournalStamp, bool) {
	var st unix.Stat_t
	if root == nil || !rollbackRootMatches(root, root.Name()) ||
		unix.Fstat(int(root.Fd()), &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Nlink == 0 {
		return upgradeJournalStamp{}, false
	}
	return interruptedStamp(st), true
}

func ownerFileStamp(fd int, size int64) (upgradeJournalStamp, bool) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Gid != 0 ||
		st.Nlink != 1 || st.Size != size || st.Ino == 0 {
		return upgradeJournalStamp{}, false
	}
	return interruptedStamp(st), true
}

func openOwnerFile(root *os.File, name string, flags uint64) (int, error) {
	defer runtime.KeepAlive(root)
	return unix.Openat2(int(root.Fd()), name, &unix.OpenHow{
		Flags:   flags | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: drainResolve | unix.RESOLVE_NO_XDEV,
	})
}

// The supervisor retains this identity across launches. Never refresh it
// from a proposal or after a lost lease. A renamed lock could otherwise
// let a second launcher acquire a fresh inode while the first is busy.
type upgradeOwnerPin struct {
	// All copies held by one supervisor share this latch. Only a clean
	// retirement may clear it. A lost flock leaves recovery to the owner.
	occupied         *atomic.Bool
	dir, file, empty upgradeJournalStamp
}

func pinUpgradeOwner(root *os.File) (upgradeOwnerPin, error) {
	dir, ok := ownerDirectoryStamp(root)
	if !ok {
		return upgradeOwnerPin{}, ErrRecoveryRequired
	}
	fd, err := openOwnerFile(root, upgradeOwnerLockName, unix.O_PATH)
	if err != nil {
		return upgradeOwnerPin{}, ErrRecoveryRequired
	}
	defer unix.Close(fd)
	file, ok := ownerFileStamp(fd, 0)
	empty, vacant := readOwnerAttempt(root, "")
	after, valid := ownerDirectoryStamp(root)
	if !ok || !vacant || !valid || after != dir || empty == file {
		return upgradeOwnerPin{}, ErrRecoveryRequired
	}
	return upgradeOwnerPin{occupied: new(atomic.Bool), dir: dir, file: file, empty: empty}, nil
}

// The launcher and the post-exit reader contend on the same existing
// service-owner.lock. Neither can select a filename or create a missing
// lock. Holding this file grants no launch or workspace access.
func lockUpgradeServiceOwner(root *os.File, pin upgradeOwnerPin) (int, error) {
	dir, ok := ownerDirectoryStamp(root)
	if !ok {
		return -1, ErrRecoveryRequired
	}
	named, err := openOwnerFile(root, upgradeOwnerLockName, unix.O_PATH)
	if err != nil {
		return -1, ErrRecoveryRequired
	}
	defer unix.Close(named)
	file, ok := ownerFileStamp(named, 0)
	if !ok || dir != pin.dir || file != pin.file {
		return -1, ErrRecoveryRequired
	}
	fd, err := openOwnerFile(root, upgradeOwnerLockName, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
	if err != nil {
		return -1, ErrRecoveryRequired
	}
	current, ok := ownerFileStamp(fd, 0)
	if !ok || current != file {
		unix.Close(fd)
		return -1, ErrRecoveryRequired
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		unix.Close(fd)
		return -1, ErrRecoveryRequired
	}
	return fd, nil
}

// Borrow root until Close. Only the parent owns the fresh open file
// description. Never pass it to the child, create a missing lock, or
// reacquire a lost lock. The independent owner's notification and check
// remain mandatory through cleanup.
func acquireUpgradeOwnerLease(owner context.Context, root *os.File, pin upgradeOwnerPin, scope upgradeLaunchScope, lost <-chan struct{}, check func(context.Context) error) (*upgradeOwnerLease, error) {
	end, ok := supervisorDeadline(owner, scope.reviewed, scope.boot)
	if !ok || end.Before(scope.until) || !scope.until.Equal(scope.forward.Add(upgradeCleanupGrace)) ||
		!time.Now().Before(scope.forward) || lost == nil || check == nil {
		return nil, ErrRecoveryRequired
	}
	if pin.occupied == nil || !pin.occupied.CompareAndSwap(false, true) {
		return nil, ErrRecoveryRequired
	}
	fd, err := lockUpgradeServiceOwner(root, pin)
	if err != nil {
		pin.occupied.Store(false)
		return nil, ErrRecoveryRequired
	}
	p := &upgradeOwnerLease{occupied: pin.occupied, root: root, dir: pin.dir, file: pin.file, held: os.NewFile(uintptr(fd), upgradeOwnerLockName),
		owner: owner, lost: lost, until: scope.until, scope: scope, attempt: ownerAttempt{stamp: pin.empty}}
	p.self = p
	if !p.intact() || !time.Now().Before(scope.forward) {
		p.Close()
		return nil, ErrRecoveryRequired
	}
	p.grant = boundUpgradeLaunchGrant(scope, lost, func(step context.Context) error {
		if !p.intact() || check(step) != nil || !p.intact() {
			p.mu.Lock()
			p.failed = true
			p.mu.Unlock()
			return ErrRecoveryRequired
		}
		return nil
	}, p)
	return p, nil
}

func (p *upgradeOwnerLease) intact() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.intactLocked()
}

func (p *upgradeOwnerLease) intactLocked() bool {
	if p.held == nil || p.failed {
		return false
	}
	p.failed = true
	if !ownerSlotIntact(p.root, int(p.held.Fd()), p.dir, p.file, p.attempt) {
		return false
	}
	select {
	case <-p.lost:
		return false
	default:
	}
	p.failed = upgradeReviewExpired(p.owner) || !time.Now().Before(p.until)
	return !p.failed
}

// Shared by the launch lease and the read-only post-exit diagnostic.
func ownerSlotIntact(root *os.File, fd int, directory, file upgradeJournalStamp, slot ownerAttempt) bool {
	dir, ok := ownerDirectoryStamp(root)
	if !ok || dir != directory {
		return false
	}
	named, err := openOwnerFile(root, upgradeOwnerLockName, unix.O_PATH)
	if err != nil {
		return false
	}
	defer unix.Close(named)
	current, ok := ownerFileStamp(named, 0)
	held, valid := ownerFileStamp(fd, 0)
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if !ok || !valid || current != file || held != current || err != nil || flags&unix.FD_CLOEXEC == 0 ||
		!fsidentity.ExclusiveFlockHeld(fd, file.Ino) {
		return false
	}
	attempt, matches := readOwnerAttempt(root, slot.raw)
	if !matches || attempt != slot.stamp {
		return false
	}
	dir, ok = ownerDirectoryStamp(root)
	return ok && dir == directory
}

// Check the local descriptor and path even while an owner callback, stage
// exchange or child wait is blocked. The independent loss notification is
// still required: sampling cannot exclude intervening service changes.
// Never take the lifetime mutex here or call the external owner.
func (p *upgradeOwnerLease) monitor(ctx context.Context, cancel context.CancelFunc, done chan<- struct{}) {
	defer close(done)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if !p.intact() {
				cancel()
				return
			}
		}
	}
}

func (p *upgradeOwnerLease) attach(l *installedLifetime) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active != nil || !p.intactLocked() {
		return false
	}
	p.active = l
	return true
}

// Only the admitted lifetime can retire after the child has been reaped.
// Revocation cancels the child but cannot release a still-held descriptor.
func (p *upgradeOwnerLease) retire(l *installedLifetime) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active != l {
		return false
	}
	p.active = nil
	return p.intactLocked()
}

// Keep the supervisor pin occupied after an uncertain launch, including
// a missing or invalid receipt. Recovery must reconcile the previous
// attempt before a supervisor can provision a new pin.
func (p *upgradeOwnerLease) finishLaunch(confirmed bool) error {
	if !confirmed {
		p.mu.Lock()
		p.failed = true
		p.mu.Unlock()
	}
	return p.Close()
}

func (p *upgradeOwnerLease) Close() error {
	if p == nil || p.self != p {
		return ErrRecoveryRequired
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active != nil || p.held == nil {
		return ErrRecoveryRequired
	}
	ok := p.intactLocked()
	file := p.held
	p.held = nil
	if file.Close() != nil || !ok {
		return ErrRecoveryRequired
	}
	// Even a verified receipt does not settle a real installed attempt.
	if p.attempt.raw == "" {
		p.occupied.Store(false)
	}
	return nil
}
