package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"time"
)

// Caller owns the service transition window and pins the original host
// namespaces and roots. A comparison cannot exclude an intervening writer.
// No result from this diagnostic authorizes restoration or startup.
func (w upgradeIssuerWitness) reviewStoppedRollbackLocked(ctx context.Context, data, opt, cgroups *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, files upgradeFormFiles) (map[string]bool, error) {
	if data == nil || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	stamp, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	// All cooperating callers take DATA before the shared unit directory.
	units, err := lockRollbackDirectory(files.units, filepath.Dir(unitPath(nodeUnitName)), true)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer units.held.Close()
	// Forwarding recovery uses the configuration directory independently
	// of DATA. Take its nonblocking lock before the first issuer challenge.
	config, err := lockRollbackConfig(files.config, configRoot)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer config.held.Close()
	roots := func() bool {
		return rollbackRootMatches(opt, "/opt") && units.intact() &&
			config.intact() && files.backups != nil && rollbackRootMatches(files.backups, files.backups.Name()) && stoppedUpgradeRoot(cgroups)
	}
	if !roots() || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	services := rollbackServices{units: observeRollbackUnits, groups: func(device uint64, node, helper string) ([4]uint64, error) {
		if !roots() {
			return [4]uint64{}, ErrRecoveryRequired
		}
		return rollbackGroups(cgroups, device, node, helper)
	}}
	forms, err := services.review(ctx, w, data, opt, s, prior, rows, reviewed, historical, files)
	if err != nil || !roots() || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	if final, err := lockedUpgradeDataStamp(data); err != nil || final != stamp || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	return forms, nil
}

type rollbackServices struct {
	units  func(context.Context, Plan) (rollbackUnits, error)
	groups func(uint64, string, string) ([4]uint64, error)
}

// Keep the first authenticated service and file observations private to
// this review. A failed or incomplete observation cannot supply forms.
func (r rollbackServices) review(ctx context.Context, w upgradeIssuerWitness, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, files upgradeFormFiles) (map[string]bool, error) {
	var proof upgradeHistoricalProof
	var stamp upgradeJournalStamp
	var first upgradeFormScan
	var previous rollbackUnits
	var ids [4]uint64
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
		groups, err := r.groups(proof.Generation.CgroupDevice, units.nodeControl, units.helperControl)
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
		if !sample(step, false) {
			return ErrRecoveryRequired
		}
		// Reading the pinned files can outlast a service transition.
		// Compare units and cgroups again before reviewInterruption
		// rechecks both releases, the journal and the DATA lock.
		if _, _, err := files.confirm(step, first); err != nil || !sample(step, false) {
			return ErrRecoveryRequired
		}
		return nil
	}}
	_, forms, err := w.reviewInterruption(ctx, data, s, prior, rows, reviewed, historical, observe, releases, true)
	return forms, err
}
