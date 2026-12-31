//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package serviceinstall

import (
	"context"
	"os"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// These are supervisor paths. No wire field names a file. The child alone
// writes launch-health, the operator CLI alone writes confirmation. Each
// digest is deposited on the other guest under a separately pinned role.
const (
	ins01HealthParent  = "/root/ins01vm"
	ins01ArchiveParent = "/root/operator/archive"
)

type ins01CustodyFile struct {
	dir           *os.File
	parent, entry retirementStamp
	name          string
	limit         int64
}

func (f ins01CustodyFile) named() bool {
	if f.dir == nil {
		return false
	}
	if _, ok := ownerDirectoryStamp(f.dir); !ok {
		return false
	}
	st, err := retirementOpened(f.dir, true)
	return err == nil && st.dev == f.parent.dev && st.ino == f.parent.ino
}

func (f *ins01CustodyFile) initial() bool {
	dir, ok := ins01InventoryDir(f.dir)
	if !ok {
		return false
	}
	f.parent = dir
	return f.named()
}

func (f ins01CustodyFile) inspect() (retirementStamp, retirementStamp, error) {
	var zero retirementStamp
	if !f.named() {
		return zero, zero, ErrRecoveryRequired
	}
	dir, ok := ins01InventoryDir(f.dir, f.name)
	file, err := privateEntryNamed(f.dir, f.name, false, f.limit)
	var st unix.Stat_t
	if !ok || err != nil || file.dev != dir.dev ||
		unix.Fstatat(int(f.dir.Fd()), f.name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Gid != 0 || st.Ino != file.ino ||
		st.Dev != file.dev || st.Ctim != file.changed || !f.named() {
		return zero, zero, ErrRecoveryRequired
	}
	return dir, file, nil
}
func (f *ins01CustodyFile) pin() bool {
	var err error
	f.parent, f.entry, err = f.inspect()
	return err == nil
}
func (f ins01CustodyFile) unchanged() bool {
	dir, entry, err := f.inspect()
	return err == nil && entry == f.entry && dir == f.parent
}

func ins01ArchiveSubdir(parent, name string) (*os.File, error) {
	if !(parent == ins01HealthParent && (name == "launch-confirmation-pins" || name == "settlement" || name == "comparison") ||
		parent == ins01SettlementRoot && (name == "archive" || name == "pins") ||
		parent == ins01ArchiveParent && (name == "health-pins" || name == "confirmation")) {
		return nil, ErrRecoveryRequired
	}
	flags := uint64(unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW)
	fd, err := unix.Openat2(unix.AT_FDCWD, parent, &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	d := os.NewFile(uintptr(fd), parent)
	defer d.Close()
	before, ok := ownerDirectoryStamp(d)
	var fs unix.Statfs_t
	if !ok || unix.Fstatfs(fd, &fs) != nil || uint32(fs.Type) != unix.EXT4_SUPER_MAGIC ||
		unix.Mkdirat(fd, name, 0700) != nil || d.Sync() != nil {
		return nil, ErrRecoveryRequired
	}
	sub, err := unix.Openat2(fd, name, &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	out := os.NewFile(uintptr(sub), parent+"/"+name)
	child, ok := ownerDirectoryStamp(out)
	after, valid := ownerDirectoryStamp(d)
	if !ok || !valid || before.Dev != after.Dev || before.Ino != after.Ino || child.Dev != before.Dev ||
		child.Ino == before.Ino || out.Sync() != nil || d.Sync() != nil {
		out.Close()
		return nil, ErrRecoveryRequired
	}
	return out, nil
}

// INS01RollbackVault holds no TLS keys. Exactly one process retains this
// instance from the live exchange through the post-child review.
type INS01RollbackVault struct {
	installed                       bool
	reg                             upgradegrant.RollbackHeartbeatRegistration
	pins, record                    ins01CustodyFile
	frozen, closed, bound, released atomic.Bool
	writer, reader                  atomic.Bool
	publication                     atomic.Pointer[ins01CustodyFile]
	handoff                         atomic.Pointer[os.File]
	commitment                      string
}

func INS01OpenRollbackVault(r upgradegrant.RollbackHeartbeatRegistration, installed bool) (*INS01RollbackVault, error) {
	if !INS01EligiblePair || os.Getenv("SB_INS01_ACTION") != "peer-rollback-v1" || os.Geteuid() != 0 || os.Getuid() != 0 ||
		os.Getgid() != 0 || os.Getegid() != 0 || !r.Valid() || time.Now().Before(r.RollbackIntent) || !time.Now().Before(r.Expires) {
		return nil, ErrRecoveryRequired
	}
	v := &INS01RollbackVault{reg: r, installed: installed}
	v.pins.limit = operatorPinLimit
	plan := r.Binding.PlanSHA256
	var err error
	if installed {
		v.pins.name = plan + ".pin"
		v.record.name, v.record.limit = plan+".health", rollbackObservationLimit
		v.record.dir, err = ins01PrivateDir(ins01HealthPath)
		if err == nil {
			v.pins.dir, err = ins01ArchiveSubdir(ins01HealthParent, "launch-confirmation-pins")
		}
	} else {
		v.pins.name = plan + ".health.pin"
		v.record.name, v.record.limit = plan+".confirmation", operatorConfirmationLimit
		v.pins.dir, err = ins01ArchiveSubdir(ins01ArchiveParent, "health-pins")
		if err == nil {
			v.record.dir, err = ins01ArchiveSubdir(ins01ArchiveParent, "confirmation")
		}
	}
	if err != nil || !v.pins.initial() || !v.record.initial() ||
		v.pins.parent.dev != v.record.parent.dev || v.pins.parent.ino == v.record.parent.ino {
		v.Close()
		return nil, ErrRecoveryRequired
	}
	return v, nil
}

func (v *INS01RollbackVault) store() operatorPinStore {
	role := witnessPin
	if v.installed {
		role = confirmationPin
	}
	return operatorPinStore{role: role, dir: v.pins.dir, node: v.reg.Node, plan: v.reg.Binding.PlanSHA256, syncFile: (*os.File).Sync}
}

// Each archive.Load brackets its read with two fresh challenges. In
// addition to the immediate retention read, the live witness must read
// health before and after appendClosedRecord publishes the receipt.
const (
	ins01ConfirmationPublishes = 1
	ins01PinReadsPerLoad       = 2
	ins01LiveReceiptChecks     = 2
)

func ins01CustodyRequests(installed, publish bool) int {
	if !publish {
		if !installed {
			return 0
		}
		return ins01PinReadsPerLoad
	}
	n := ins01ConfirmationPublishes + ins01PinReadsPerLoad
	if !installed {
		n += ins01LiveReceiptChecks * ins01PinReadsPerLoad
	}
	return n
}

// The separate read-only confirmation channel can never publish.
func (v *INS01RollbackVault) Serve(ctx context.Context, l UpgradeListener, publish bool) error {
	if v == nil || v.closed.Load() || upgradeReviewExpired(ctx) || l.Listener == nil || (!v.installed && !publish) {
		return ErrRecoveryRequired
	}
	expected := "192.0.2.2:17507"
	if v.installed {
		expected = "192.0.2.1:17505"
		if publish {
			expected = "192.0.2.1:17504"
		}
	}
	if l.Listener.Addr().String() != expected || v.frozen.Load() && (!v.installed || publish) {
		return ErrRecoveryRequired
	}
	if !v.frozen.Load() {
		role := &v.reader
		if publish {
			role = &v.writer
		}
		if !role.CompareAndSwap(false, true) {
			return ErrRecoveryRequired
		}
	}
	n := ins01CustodyRequests(v.installed, publish)
	serve := l.ServePin
	if !v.installed {
		serve = l.ServeWitnessPin
	}
	for i := range n {
		if !v.pins.named() || serve(ctx, v.pins.dir, v.reg.Node, v.reg.Binding.PlanSHA256, publish && i == 0) != nil ||
			!v.pins.named() || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		if publish && i == 0 {
			placed := v.pins
			if !placed.pin() || !v.publication.CompareAndSwap(nil, &placed) {
				return ErrRecoveryRequired
			}
		}
		if placed := v.publication.Load(); placed != nil && !placed.unchanged() {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// Call only after every live request completed and its listener was closed.
// Snapshot the identities at handoff, then challenge the original digest.
// No read writes, repairs or reconstructs an absent pin from local bytes.
func (v *INS01RollbackVault) Freeze(ctx context.Context) error {
	if v == nil || upgradeReviewExpired(ctx) || v.closed.Load() || !v.frozen.CompareAndSwap(false, true) ||
		!v.writer.Load() || v.reader.Load() != v.installed || !v.record.pin() {
		return ErrRecoveryRequired
	}
	placed := v.publication.Load()
	if placed == nil || placed.dir != v.pins.dir || !placed.unchanged() {
		return ErrRecoveryRequired
	}
	v.pins = *placed
	pin, err := v.store().current(ctx)
	if err != nil || !validHash(pin) {
		return ErrRecoveryRequired
	}
	v.commitment = pin
	return v.Check(ctx)
}

func (v *INS01RollbackVault) Check(ctx context.Context) error {
	if v == nil || !v.frozen.Load() || v.closed.Load() || upgradeReviewExpired(ctx) ||
		!validHash(v.commitment) || !v.pins.unchanged() || !v.record.unchanged() {
		return ErrRecoveryRequired
	}
	pin, err := v.store().current(ctx)
	if err != nil || pin != v.commitment || !v.pins.unchanged() || !v.record.unchanged() || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

func (v *INS01RollbackVault) Close() error {
	if v == nil || !v.closed.CompareAndSwap(false, true) {
		return ErrRecoveryRequired
	}
	var result error
	if leaked := v.handoff.Swap(nil); leaked != nil {
		leaked.Close()
		result = ErrRecoveryRequired
	}
	for _, f := range []*os.File{v.record.dir, v.pins.dir} {
		if f != nil && f.Close() != nil {
			result = ErrRecoveryRequired
		}
	}
	return result
}
