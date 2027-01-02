package serviceinstall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/hostpath"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Close references in reverse acquisition order. A lost pin or late
// close failure invalidates the entire result, including after a good scan.
type rebootReadback struct {
	close []func() error
}

func (v *rebootReadback) directory(name string) (*os.File, error) {
	d, err := openVerificationDirectory(name)
	if err == nil {
		v.close = append(v.close, d.Close)
	}
	return d, err
}

func (v *rebootReadback) archive(root, name string) (*os.File, error) {
	dir, err := hostpath.Join(root, name)
	if err != nil || len(dir) > 4095 {
		return nil, ErrRecoveryRequired
	}
	return v.directory(dir)
}

func (v *rebootReadback) release() error {
	var failure error
	for i := len(v.close) - 1; i >= 0; i-- {
		if v.close[i]() != nil {
			failure = ErrRecoveryRequired
		}
	}
	v.close = nil
	return failure
}

func verificationRefusal(stage string) error {
	return fmt.Errorf("upgrade verification refused at %s: %w", stage, ErrRecoveryRequired)
}

func checkRebootRollback(parent context.Context, planPath, recoveryDir string, want RebootVerification) (result VerifiedReboot, failure error) {
	if os.Geteuid() != 0 || os.Getuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return VerifiedReboot{}, errors.New("installed reboot verification requires root")
	}
	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()
	var v rebootReadback
	defer func() {
		if v.release() != nil || ctx.Err() != nil {
			result, failure = VerifiedReboot{}, verificationRefusal("release")
		}
	}()
	origin, retained, err := v.lockOrigin(ctx, planPath, recoveryDir, rebootOriginPins{want.CheckpointSHA256, want.OperatorIntentSHA256})
	if err != nil {
		return VerifiedReboot{}, err
	}
	return v.verifyInstallation(ctx, origin, want, retained)
}

// Lock the original owner before DATA or service directories. Both the
// source-only recovery and subsequent verifier retain exactly these files.
func (v *rebootReadback) lockOrigin(ctx context.Context, planPath, recoveryDir string, want rebootOriginPins) (*rebootOrigin, func() bool, error) {
	parentDir, err := v.directory(filepath.Dir(planPath))
	if err != nil {
		return nil, nil, verificationRefusal("original plan")
	}
	root, err := v.directory(recoveryDir)
	if err != nil {
		return nil, nil, verificationRefusal("recovery root")
	}
	checkpoints, err := v.archive(root.Name(), "launch-reboot")
	if err != nil {
		return nil, nil, verificationRefusal("checkpoint directory")
	}
	r, err := readRebootOrigin(ctx, parentDir, checkpoints, planPath, want)
	if err != nil {
		return nil, nil, verificationRefusal("original checkpoint")
	}
	// Neither the owner slot nor its separate intent archive may be recreated.
	// Take the existing owner's lock before DATA and the service directories.
	owner, err := v.archive(root.Name(), "launch-owner")
	if err != nil {
		return nil, nil, verificationRefusal("service owner")
	}
	fd, err := lockUpgradeServiceOwner(owner, upgradeOwnerPin{dir: r.owner.Directory, file: r.owner.Lock})
	if err != nil {
		return nil, nil, verificationRefusal("owner lock")
	}
	v.close = append(v.close, func() error { return unix.Close(fd) })
	intent, err := v.archive(root.Name(), "launch-intent")
	if err != nil {
		return nil, nil, verificationRefusal("intent archive")
	}
	retained := func() bool {
		return time.Now().Before(r.proof.CertificateExpires) && rollbackRootMatches(root, recoveryDir) &&
			r.unchanged(parentDir, checkpoints, owner, intent, planPath, fd)
	}
	if upgradeReviewExpired(ctx) || !retained() {
		return nil, nil, verificationRefusal("operator intent")
	}
	return r, retained, nil
}

func (v *rebootReadback) lockInstallation(r *rebootOrigin) (*os.File, error) {
	data, err := v.directory(r.proof.Host.DataDir)
	if err != nil || unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, verificationRefusal("installation lock")
	}
	stamp, err := lockedUpgradeDataStamp(data)
	uuid, uerr := fsidentity.XFSUUID(int(data.Fd()))
	if err != nil || uerr != nil || uuid != r.owner.Data.FilesystemUUID || stamp.Ino != r.owner.Data.DataInode || stamp.Dev != r.owner.Data.DataDevice {
		return nil, verificationRefusal("installation identity")
	}
	return data, nil
}

func (v *rebootReadback) verifyInstallation(ctx context.Context, r *rebootOrigin, want RebootVerification, retained func() bool) (VerifiedReboot, error) {
	var zero VerifiedReboot
	data, err := v.lockInstallation(r)
	if err != nil {
		return zero, err
	}
	files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	agent, err := files.open(data, "service-agent", true)
	if err != nil {
		return zero, verificationRefusal("agent directory")
	}
	v.close = append(v.close, agent.Close)
	state := restoredObserverState{data: data, agent: agent}
	var dirs observationRoots
	for _, item := range []struct {
		name string
		dir  **os.File
	}{{"/opt", &dirs.opt}, {TeardownUnitDir, &dirs.units}, {configRoot, &dirs.config}} {
		if *item.dir, err = v.directory(item.name); err != nil {
			return zero, verificationRefusal("service directories")
		}
	}
	roots, err := lockUpgradeServiceRoots(data, dirs.units, dirs.config, TeardownUnitDir, configRoot)
	if err != nil {
		return zero, verificationRefusal("service locks")
	}
	v.close = append(v.close, roots.units.held.Close, roots.config.held.Close)
	refs, err := holdUpgradeUnits(ctx, openUpgradeBus)
	if err != nil {
		return zero, verificationRefusal("service references")
	}
	v.close = append(v.close, refs.release)
	guard := func(step context.Context) error {
		if upgradeReviewExpired(step) || !retained() || !roots.intact() || !dirs.intact() || !state.intact(r.proof) ||
			!rollbackSelectorClear(upgradegrant.ReadRollbackSelector) || refs.check(step) != nil || upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if guard(ctx) != nil {
		return zero, verificationRefusal("held installation")
	}
	before, err := scanUpgradeJournal(data, nil)
	if err != nil {
		return zero, verificationRefusal("journal scan")
	}
	plan, receipt, err := verifyRebootJournal(before, r.checkpoint, r.proof, want)
	if err != nil {
		return zero, verificationRefusal("signed history")
	}
	if receipt.BootID != r.decision.BootID || receipt.DecisionSHA256 != r.decision.Decision || receipt.Binding.PlanSHA256 != r.decision.Plan {
		return zero, verificationRefusal("recovery decision")
	}
	// Observe identical original paths, records and release files across the
	// health check. Reopen the backup name on both sides, never a cached view.
	scan := func() (upgradeFormScan, interruptedReleaseStamps, error) {
		files, err := dirs.openForms(data, r.decision.Plan, false)
		if err != nil {
			return upgradeFormScan{}, interruptedReleaseStamps{}, ErrRecoveryRequired
		}
		forms, err := files.scan(ctx)
		if files.backups.Close() != nil || err != nil {
			return upgradeFormScan{}, interruptedReleaseStamps{}, ErrRecoveryRequired
		}
		releases, err := dirs.scanRelease(ctx, r.proof.Installed.Agent.SHA256, r.decision.Plan, before, true)
		if err != nil || verifyRebootFiles(r.proof, plan, r.checkpoint, receipt, before.records[before.attempts[0]], forms, releases) != nil || guard(ctx) != nil {
			return upgradeFormScan{}, interruptedReleaseStamps{}, ErrRecoveryRequired
		}
		return forms, releases, nil
	}
	forms, releases, err := scan()
	if err != nil {
		return zero, verificationRefusal("restored files")
	}
	err = verifyRebootContinuity(ctx, before, agent.Name(), func() (*upgradeJournalSnapshot, error) {
		if verifyRebootRunning(ctx, r.proof, plan, receipt, forms.files[1][configRoot+"/preflight.json"].body, releases.installed[1], guard) != nil {
			return nil, verificationRefusal("running services")
		}
		current, again, err := scan()
		if err != nil || again != releases || !reflect.DeepEqual(forms, current) {
			return nil, verificationRefusal("file continuity")
		}
		after, err := scanUpgradeJournal(data, nil)
		if err != nil {
			return nil, verificationRefusal("journal rescan")
		}
		if checkDisabledUpgrade(ctx) != nil || guard(ctx) != nil {
			return nil, verificationRefusal("final installation")
		}
		return after, nil
	})
	if err != nil {
		return zero, err
	}
	return verifiedReboot(receipt, want), nil
}

// A heartbeat can commit to the control plane just before the agent
// replaces identity.json. If only that directory's metadata moved, take
// one more complete live observation under the original locks and deadline.
// Success still requires two identical scans bracketing the health checks.
func verifyRebootContinuity(ctx context.Context, before *upgradeJournalSnapshot, state string, observe func() (*upgradeJournalSnapshot, error)) error {
	for range 2 {
		if upgradeReviewExpired(ctx) || before == nil || observe == nil {
			return verificationRefusal("journal continuity")
		}
		after, err := observe()
		if err != nil {
			return err
		}
		if upgradeReviewExpired(ctx) || !sameJournalAcrossHeartbeat(before, after, state) {
			return verificationRefusal("journal continuity")
		}
		if before.stamps[state] == after.stamps[state] {
			return nil
		}
		before = after
	}
	return verificationRefusal("unstable agent state")
}
