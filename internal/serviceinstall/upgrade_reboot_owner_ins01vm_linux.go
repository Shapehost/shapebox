//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"database/sql"
	"os"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

type rebootReview struct {
	order             INS01RebootOrder
	checkpoint        rebootCheckpoint
	proof             upgradeHistoricalProof
	plan              upgradeJournalPlan
	db                *sql.DB
	pins              INS01RebootHealthPins
	dirs              ins01LaunchRoots
	roots             *upgradeServiceRoots
	stage             *terminalStage
	files             upgradeFormFiles
	journal           *upgradeJournalSnapshot
	initial           upgradeInitialInstall
	fleet             *hostruntime.FleetHandoff
	refs              *upgradeUnitRefs
	stopped           ins01RebootStopped
	agent             *upgradeAgentLock
	held              func(context.Context) error
	recovered, intent time.Time
	forms             upgradeFormScan
}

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
	stopped, err := observeINS01RebootStopped(ctx, p.Installed, boot, dirs.root)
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
	full, err := scanUpgradeJournal(data, nil)
	if err != nil || !ins01InterruptJournal(full, journal, data.Name(), c.Agent) {
		return nil, "reboot-publication-state"
	}
	if !owned() || !roots.intact() || refs.check(ctx) != nil {
		return nil, "reboot-custody"
	}
	r := &rebootReview{order: q, checkpoint: c, proof: p, plan: plan, db: db, pins: c.healthPins(p, schema), dirs: dirs, roots: roots,
		journal: journal, refs: refs, stopped: stopped, initial: upgradeInitialInstall{Plan: c.InitialPlan, HelperPreflight: c.Preflight}}
	return r.withFiles(ctx, owned)
}

func (r *rebootReview) withFiles(ctx context.Context, owned func() bool) (out []byte, why string) {
	closer := func(fn func() error) {
		if fn() != nil && why == "" {
			out, why = nil, "reboot-file-release"
		}
	}
	data, c := r.roots.data, r.checkpoint
	scratch := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	work, err := scratch.open(data, terminalStageName, true)
	if err != nil {
		return nil, "reboot-stage-directory"
	}
	defer closer(work.Close)
	r.stage, err = pinTerminalStage(data, work)
	if err != nil {
		return nil, "reboot-stage"
	}
	r.files, err = r.dirs.forms.openForms(data, r.order.Plan, false)
	if err != nil {
		return nil, "reboot-forms"
	}
	defer closer(r.files.backups.Close)
	// Keep an independent worker exclusion while the node lifetime lock
	// must pass to the source process. Both descriptors die on reboot.
	state := r.dirs.state
	var worker ins01WorkerHold
	if unix.Flock(int(state.agent.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil || worker.retain(ctx, state, state.agent) != nil {
		return nil, "reboot-worker"
	}
	defer closer(worker.close)
	r.agent, err = pinUpgradeAgentLock(state.agent)
	if err != nil {
		return nil, "reboot-agent-lock"
	}
	defer closer(func() error {
		if r.agent.held != nil {
			return r.agent.close()
		}
		return nil
	})
	if !r.agent.matches(state.agent) || !r.identityIntact() || !owned() {
		return nil, "reboot-identity"
	}
	r.fleet, err = hostruntime.INS01RebootFleet(r.proof.Installed.Config.Runtime.Capacity)
	if err != nil {
		return nil, "reboot-fleet-lock"
	}
	defer closer(r.fleet.Close)
	r.held = func(step context.Context) error {
		if upgradeReviewExpired(step) || !owned() || !r.fleet.Intact() || !worker.intact(step) || !r.stage.intact() ||
			!r.roots.intact() || !r.dirs.holds(r.proof.Installed) || !r.dirs.state.intact(r.proof) ||
			!rollbackSelectorClear(upgradegrant.ReadRollbackSelector) || r.refs.check(step) != nil ||
			r.agent.held != nil && (!r.agent.matches(state.agent) || !r.identityIntact()) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if r.idle(ctx) != nil || CheckINS01RebootDrained(ctx, r.db, r.pins, c.Baseline, r.held) != nil {
		return nil, "reboot-drain"
	}
	r.recovered = time.Now().UTC()
	if r.recovered.Before(c.Times[6]) || !r.recovered.Before(r.proof.CertificateExpires) {
		return nil, "reboot-clock"
	}
	if why := r.restore(ctx); why != "" {
		return nil, why
	}
	return r.restart(ctx)
}

func (r *rebootReview) identityIntact() bool {
	id, err := r.dirs.state.identityPin()
	c := r.checkpoint
	return err == nil && id == (observerIdentity{c.Agent, c.Identity, c.IdentitySHA256})
}

func (r *rebootReview) idle(ctx context.Context) error {
	if r.agent.held == nil || r.held(ctx) != nil {
		return ErrRecoveryRequired
	}
	sample, err := observeINS01RebootStopped(ctx, r.proof.Installed, r.order.BootID, r.dirs.root)
	if err != nil || !reflect.DeepEqual(sample, r.stopped) || r.held(ctx) != nil {
		return ErrRecoveryRequired
	}
	return nil
}
