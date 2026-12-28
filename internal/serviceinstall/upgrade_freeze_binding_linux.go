package serviceinstall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"time"
)

// Private diagnostic bytes. No reader may infer authority to thaw from them.
type upgradeFreezeIntent struct {
	Version                                         int
	Nonce, NodeID, InstalledPlanSHA256              string
	DataDevice, DataInode                           uint64
	Attempt                                         upgradeReplayBinding
	AdmissionClosedSHA256, GenerationSHA256, BootID string
	CgroupDevice, CgroupInode                       uint64
	HelperPID                                       int
	HelperStart                                     uint64
	HelperSHA256                                    string
	Executable                                      upgradeJournalStamp
}

// The caller supplies the independently authenticated settled history and
// current proposal under DATA. publish exclusively creates this attempt,
// stages the files and closes admission. It must never resume or overwrite
// an attempt. The caller also holds exclusive freezer control and pins the
// original process and group in check, owner and revalidate.
func runForwardFreeze(ctx context.Context, data, dir *os.File, reviewed string, authenticated *upgradeJournalSnapshot, e upgradePlanEvidence, helper upgradeHelperProcess, clock func() time.Time, publish func(context.Context) error, w upgradeFreezeWindow) error {
	return runForwardFreezeThen(ctx, data, dir, reviewed, authenticated, e, helper, clock, publish, w, nil)
}

type finishFreeze func(context.Context, *freezePrefix, func(context.Context) error) error

func runForwardFreezeThen(ctx context.Context, data, dir *os.File, reviewed string, authenticated *upgradeJournalSnapshot, e upgradePlanEvidence, helper upgradeHelperProcess, clock func() time.Time, publish func(context.Context) error, w upgradeFreezeWindow, finish finishFreeze) error {
	var plan upgradeJournalPlan
	if upgradeReviewExpired(ctx) || data == nil || dir == nil || clock == nil || publish == nil || w.intent != nil ||
		w.check == nil || w.freeze == nil || w.inventory == nil || w.owner == nil || w.thaw == nil || w.drained == nil || w.revalidate == nil ||
		!canonicalUpgradeRecord(reviewed, &plan) || plan.Version != 1 || !helper.pinned() || helper.digest != e.Generation.HelperSHA256 {
		return ErrRecoveryRequired
	}
	installed, g := e.Installed, e.Generation
	root, err := lockedUpgradeDataStamp(data)
	if err != nil || data.Name() != installed.Config.Installer.DataDir || data.Name() != installed.Snapshot.DataDir ||
		root.Dev != installed.Snapshot.DataDevice || root.Ino != installed.Snapshot.DataInode ||
		strings.HasPrefix(dir.Name()+"/", data.Name()+"/") || strings.HasPrefix(data.Name()+"/", dir.Name()+"/") {
		return ErrRecoveryRequired
	}
	empty, err := freezeDirectoryStamp(dir, false)
	if err != nil || empty.Dev == root.Dev && empty.Ino == root.Ino {
		return ErrRecoveryRequired
	}
	auth, err := json.Marshal(plan.Authorization)
	timer := upgradeReviewClock{clock: clock}
	expires := plan.Authorization.Payload.ExpiresAt
	if err != nil || validateUpgradePlanAuthority(plan.Binding, auth, e, timer.sample()) != nil {
		return ErrRecoveryRequired
	}
	initial := timer
	// Take the external observation before the last history, grant and
	// DATA checks. Never publish for an already used controller.
	if c := w.control; c != nil {
		if c.used || c.barrier != nil {
			return ErrRecoveryRequired
		}
		if frozen, err := c.observe(ctx, false); err != nil || frozen {
			return ErrRecoveryRequired
		}
	}
	// Retain the original monotonic deadline as well as a fresh wall
	// sample after the external ownership check.
	if timer.sample().IsZero() {
		return ErrRecoveryRequired
	}
	before, err := scanUpgradeJournal(data, nil)
	if err != nil || !reflect.DeepEqual(before, authenticated) || !before.readyForFreeze(e, plan.Binding) || timer.check(ctx, expires, e.CertificateExpires) != nil {
		return ErrRecoveryRequired
	}
	current, err := lockedUpgradeDataStamp(data)
	if err != nil || current != root || initial.check(ctx, expires, e.CertificateExpires) != nil || timer.check(ctx, expires, e.CertificateExpires) != nil || publish(ctx) != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	prefix, err := captureFreezePrefix(data, hash([]byte(reviewed)))
	if err != nil || prefix.root.Dev != root.Dev || prefix.root.Ino != root.Ino {
		return ErrRecoveryRequired
	}

	if w.closed != nil {
		if !reflect.DeepEqual(prefix, w.closed) || !prefix.extendsLive(before) {
			return ErrRecoveryRequired
		}
	} else if !prefix.extends(before) {
		return ErrRecoveryRequired
	}

	var nonce [32]byte
	rand.Read(nonce[:])
	raw, err := json.Marshal(upgradeFreezeIntent{
		Version: 1, Nonce: hex.EncodeToString(nonce[:]), NodeID: e.NodeID, InstalledPlanSHA256: installed.Digest,
		DataDevice: root.Dev, DataInode: root.Ino, Attempt: prefix.binding, AdmissionClosedSHA256: prefix.closedDigest,
		GenerationSHA256: plan.Binding.GenerationSHA256, BootID: g.BootID, CgroupDevice: g.CgroupDevice, CgroupInode: g.CgroupInode,
		HelperPID: helper.pid, HelperStart: helper.start, HelperSHA256: helper.digest, Executable: helper.executable,
	})
	if err != nil {
		return ErrRecoveryRequired
	}
	var pin *freezeIntentFile
	defer func() {
		if pin != nil {
			pin.file.Close()
		}
	}()
	w.intent = func(ctx context.Context) error {
		stamp, err := freezeDirectoryStamp(dir, false)
		if err != nil || stamp != empty {
			return ErrRecoveryRequired
		}
		pin, err = writeFreezeIntent(ctx, dir, raw)
		return err
	}
	// Check the held intent and journal after the final live observation.
	// Expiry blocks forward progress, never the independent cleanup check.
	verify := func(ctx context.Context, forward bool) error {
		if forward && (timer.sample().IsZero() || initial.check(ctx, expires, e.CertificateExpires) != nil) {
			return ErrRecoveryRequired
		}
		if prefix.verify(data) != nil || pin != nil && pin.verify(ctx, dir) != nil || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		// Reading the lock state can block. Sample the grant clocks last.
		current, err := lockedUpgradeDataStamp(data)
		if err != nil || current != prefix.root {
			return ErrRecoveryRequired
		}
		if forward {
			if initial.check(ctx, expires, e.CertificateExpires) != nil {
				return ErrRecoveryRequired
			}
			return timer.check(ctx, expires, e.CertificateExpires)
		}
		return nil
	}
	after := func(step func(context.Context) error, forward bool) func(context.Context) error {
		return func(ctx context.Context) error {
			err := step(ctx)
			if c := w.control; c != nil && forward {
				if frozen, e := c.observe(ctx, false); e != nil || frozen {
					return ErrRecoveryRequired
				}
			}
			if verify(ctx, forward) != nil {
				return ErrRecoveryRequired
			}
			return err
		}
	}
	if c := w.control; c != nil {
		c.barrier = func(ctx context.Context, forward bool) error {
			if pin == nil || verify(ctx, forward) != nil {
				return ErrRecoveryRequired
			}
			return nil
		}
	}
	// Waiting for either kernel transition can outlast the grant. Check
	// authority again before entering inventory or scanning the workspace.
	// An inventory refusal still runs the independent owner and thaw steps.
	beforeScan := func(step func(context.Context) error) func(context.Context) error {
		return func(ctx context.Context) error {
			if verify(ctx, true) != nil {
				return ErrRecoveryRequired
			}
			return step(ctx)
		}
	}
	checkThawed := w.check
	w.check = after(w.check, true)
	w.inventory = beforeScan(w.inventory)
	w.owner = after(w.owner, false)
	w.thaw = after(w.thaw, false)
	w.drained = beforeScan(after(w.drained, true))
	w.revalidate = after(w.revalidate, true)
	if err := w.runLocked(ctx, data, installed); err != nil || finish == nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// The append checks the evolving journal itself. Keep every other
	// observation live without requiring the old prefix after the write.
	stable := func(step context.Context) error {
		if upgradeReviewExpired(step) || checkThawed(step) != nil {
			return ErrRecoveryRequired
		}
		if c := w.control; c != nil {
			if !c.used || c.armed || !c.confirmed {
				return ErrRecoveryRequired
			}
			if frozen, e := c.observe(step, false); e != nil || frozen {
				return ErrRecoveryRequired
			}
		}
		if pin.verify(step, dir) != nil || timer.sample().IsZero() || initial.check(step, expires, e.CertificateExpires) != nil || timer.check(step, expires, e.CertificateExpires) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	if verify(ctx, true) != nil || stable(ctx) != nil || finish(ctx, prefix, stable) != nil || stable(ctx) != nil {
		return ErrRecoveryRequired
	}
	return nil
}

// Observation and workspace callbacks capture copies of the window before
// runForwardFreeze installs the shared controller barrier. Read it at the
// point of use after blocking calls. Pure callback fixtures have no controller.
func (w upgradeFreezeWindow) forwardAllowed(ctx context.Context) bool {
	c := w.control
	return !upgradeReviewExpired(ctx) && (c == nil || c.barrier != nil && c.barrier(ctx, true) == nil)
}
