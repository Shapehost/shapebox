//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"database/sql"
	"os"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"golang.org/x/sys/unix"
)

// INS01RecoverReboot is only linked into the installed guest test. The
// previous authority is evidence, never authority to restart the candidate.
// Require a fresh external order, the exact old disk and a new boot before
// acquiring a new independent set of locks. Never consume a partial restore.
func INS01RecoverReboot(ctx context.Context, db *sql.DB, schema string, q INS01RebootOrder) (receipt []byte, why string) {
	if upgradeReviewExpired(ctx) || !q.valid() || db == nil || schema == "" || os.Geteuid() != 0 || !INS01EligiblePair || INS01RollbackPair {
		return nil, "reboot-request"
	}
	// Allow one minute for verification, restore and readback in addition
	// to the helper's minute and the node's three-minute qualification.
	// The certificate deadline below still bounds the entire recovery.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	if err != nil || boot != q.BootID {
		return nil, "reboot-boot"
	}
	closeChecked := func(fn func() error) {
		if fn() != nil && why == "" {
			receipt, why = nil, "reboot-release"
		}
	}
	dir, err := ins01PrivateDir(rebootDirectory)
	if err != nil {
		return nil, "reboot-directory"
	}
	defer closeChecked(dir.Close)
	c, p, a, err := q.read(dir, time.Now())
	if err != nil || p.Installed.Config.Installer.EnableService {
		return nil, "reboot-checkpoint"
	}
	ctx, expire := context.WithDeadline(ctx, p.CertificateExpires)
	defer expire()
	root, err := ins01PrivateDir(ins01OwnerPath)
	if err != nil {
		return nil, "reboot-owner-root"
	}
	defer closeChecked(root.Close)
	pin := upgradeOwnerPin{occupied: new(atomic.Bool), dir: a.Directory, file: a.Lock, empty: a.Slot}
	pin.occupied.Store(true)
	fd, err := lockUpgradeServiceOwner(root, pin)
	if err != nil {
		return nil, "reboot-owner-lock"
	}
	defer closeChecked(func() error { return unix.Close(fd) })
	archive, err := ins01PrivateDir(ins01IntentPath)
	if err != nil {
		return nil, "reboot-archive"
	}
	defer closeChecked(archive.Close)
	slot := ownerAttempt{stamp: c.OwnerStamp, raw: c.Owner}
	owned := func() bool {
		return rollbackRootMatches(root, ins01OwnerPath) && ownerSlotIntact(root, fd, a.Directory, a.Lock, slot) && c.matchesIntent(archive, q)
	}
	if !owned() {
		return nil, "reboot-operator-intent"
	}
	data, err := lockData(ins01InstallerData)
	if err != nil {
		return nil, "reboot-data-lock"
	}
	defer closeChecked(data.Close)
	stamp, err := lockedUpgradeDataStamp(data)
	uuid, uerr := fsidentity.XFSUUID(int(data.Fd()))
	if err != nil || uerr != nil || uuid != a.Data.FilesystemUUID || stamp.Ino != a.Data.DataInode || stamp.Dev != a.Data.DataDevice {
		return nil, "reboot-data"
	}
	dirs, err := openINS01LaunchRoots(ctx, p.Installed)
	if err != nil {
		return nil, "reboot-roots"
	}
	defer closeChecked(dirs.close)
	roots, err := lockUpgradeServiceRoots(data, dirs.forms.units, dirs.forms.config, TeardownUnitDir, configRoot)
	if err != nil {
		return nil, "reboot-root-lock"
	}
	defer roots.close()
	refs, err := holdUpgradeUnits(ctx, openUpgradeBus)
	if err != nil {
		return nil, "reboot-unit-references"
	}
	defer closeChecked(refs.release)
	stopped, err := observeRebootStopped(ctx, p.Installed, boot, dirs.root)
	if err != nil {
		return nil, "reboot-units"
	}
	if !c.verifyReleases(ctx, p) {
		return nil, "reboot-releases"
	}
	journal, err := scanUpgradeRecords(data)
	if err != nil {
		return nil, "reboot-journal"
	}
	plan, ok := c.verifyJournal(journal, p)
	if !ok {
		return nil, "reboot-history"
	}
	ctx, stop := boundRecovery(ctx, plan.Authorization.Payload.ExpiresAt, p.CertificateExpires)
	defer stop()
	full, err := scanUpgradeJournal(data, nil)
	if err != nil || !ins01InterruptJournal(full, journal, data.Name(), c.Agent) {
		return nil, "reboot-publication-state"
	}
	if !owned() || !roots.intact() || refs.check(ctx) != nil {
		return nil, "reboot-custody"
	}
	r := &rebootReview{order: q, checkpoint: c, proof: p, plan: plan, sourceManifest: ins01CycleManifest, pins: c.healthPins(p, schema), dirs: dirs, roots: roots,
		journal: journal, refs: refs, stopped: stopped, initial: upgradeInitialInstall{Plan: c.InitialPlan, HelperPreflight: c.Preflight}}
	r.connected = func(step context.Context) bool { return !upgradeReviewExpired(step) }
	r.read = func(step context.Context) (rebootHealthRow, error) {
		return readINS01RebootHealth(step, db, r.pins, r.held)
	}
	return r.withFiles(ctx, owned)
}
