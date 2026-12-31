package serviceinstall

import (
	"context"
	"os"
	"time"
)

// Caller owns the service transition window and pins the original host
// namespaces and roots. A comparison cannot exclude an intervening writer.
// No result from this diagnostic authorizes restoration or startup.
func (w upgradeIssuerWitness) reviewStoppedRollbackLocked(ctx context.Context, data, opt, cgroups *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, files upgradeFormFiles) (map[string]bool, error) {
	return stoppedRollbackServices(cgroups).reviewLocked(ctx, w, data, opt, cgroups, s, prior, rows, reviewed, historical, files)
}

func stoppedRollbackServices(cgroups *os.File) rollbackServices {
	return rollbackServices{units: observeRollbackUnits, groups: func(device uint64, units rollbackUnits, managed bool) ([5]uint64, error) {
		return rollbackGroups(cgroups, device, units, managed)
	}}
}

func (r rollbackServices) reviewLocked(ctx context.Context, w upgradeIssuerWitness, data, opt, cgroups *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, files upgradeFormFiles) (map[string]bool, error) {
	if data == nil || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	locked, err := lockUpgradeServiceRoots(data, files.units, files.config, TeardownUnitDir, configRoot)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer locked.close()
	roots := func() bool {
		return rollbackRootMatches(opt, "/opt") && files.backups != nil &&
			rollbackRootMatches(files.backups, files.backups.Name()) && stoppedUpgradeRoot(cgroups) && locked.intact()
	}
	if !roots() || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	groups := r.groups
	r.groups = func(device uint64, units rollbackUnits, managed bool) ([5]uint64, error) {
		if groups == nil || !roots() {
			return [5]uint64{}, ErrRecoveryRequired
		}
		return groups(device, units, managed)
	}
	forms, err := r.review(ctx, w, data, opt, s, prior, rows, reviewed, historical, files)
	if err != nil || !roots() || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	return forms, nil
}

type rollbackServices struct {
	// Required when the original admission comes from an occupied slot.
	confirmReservation func(context.Context) error
	units              func(context.Context, Plan) (rollbackUnits, error)
	groups             func(uint64, rollbackUnits, bool) ([5]uint64, error)
}

// Keep the first authenticated service and file observations private to
// this review. A failed or incomplete observation cannot supply forms.
func (r rollbackServices) review(ctx context.Context, w upgradeIssuerWitness, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, files upgradeFormFiles) (map[string]bool, error) {
	var proof upgradeHistoricalProof
	var stamp upgradeJournalStamp
	var first upgradeFormScan
	var previous rollbackUnits
	var ids [5]uint64
	intact := func(step context.Context) bool {
		now, err := lockedUpgradeDataStamp(data)
		return err == nil && now == stamp && !upgradeReviewExpired(step)
	}
	sample := func(step context.Context, initial bool) bool {
		if !intact(step) {
			return false
		}
		units, err := r.units(step, proof.Installed)
		if err != nil || units.bootID != proof.Generation.BootID || !intact(step) {
			return false
		}
		groups, err := r.groups(proof.Generation.CgroupDevice, units, proof.Installed.Forwarding != nil)
		if err != nil || !intact(step) {
			return false
		}
		if initial {
			previous, ids = units, groups
		}
		return units == previous && groups == ids
	}
	// reviewInterruption authenticates the rollback intent, historical
	// installation and both releases before calling observe.
	observe := func(step context.Context) (map[string]upgradeBackupFile, map[string]upgradeBackupFile, error) {
		if data == nil || r.units == nil || r.groups == nil || upgradeReviewExpired(step) || len(historical) > 128<<10 || decode([]byte(historical), &proof) != nil || files.forwarding != (proof.Installed.Forwarding != nil) {
			return nil, nil, ErrRecoveryRequired
		}
		var err error
		stamp, err = lockedUpgradeDataStamp(data)
		if err != nil || stamp.Dev != proof.Host.DataDevice || stamp.Ino != proof.Host.DataInode || !sample(step, true) {
			return nil, nil, ErrRecoveryRequired
		}
		first, err = files.scan(step)
		if err != nil || !sample(step, false) {
			return nil, nil, ErrRecoveryRequired
		}
		return files.confirm(step, first)
	}
	releases := &interruptedReleases{opt: opt, confirmRollback: func(step context.Context) error {
		// Custody may block. Repeat all live reads after it returns, before
		// the final release, journal and DATA comparisons.
		if r.confirmReservation != nil && r.confirmReservation(step) != nil {
			return ErrRecoveryRequired
		}
		if !sample(step, false) {
			return ErrRecoveryRequired
		}
		// Reading the pinned files can outlast a service transition.
		// Compare units and cgroups again before reviewInterruption
		// rechecks both releases, the journal and the DATA lock.
		if _, _, err := files.confirm(step, first); err != nil || !sample(step, false) {
			return ErrRecoveryRequired
		}
		// The service reads can block too. Reject file changes during
		// that interval against the original stamps and contents.
		_, _, err := files.confirm(step, first)
		return err
	}}
	_, forms, err := w.reviewInterruption(ctx, data, s, prior, rows, reviewed, historical, observe, releases, true)
	return forms, err
}
