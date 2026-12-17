package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
)

// Caller owns the service transition window and pins the original host
// namespaces and roots. A comparison cannot exclude an intervening writer.
// No result from this diagnostic authorizes restoration or startup.
func (w upgradeIssuerWitness) reviewStoppedRollbackLocked(ctx context.Context, data, opt, cgroups *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, files upgradeFormFiles) (map[string]bool, error) {
	if opt == nil || opt.Name() != "/opt" || files.units == nil || files.units.Name() != filepath.Dir(unitPath(nodeUnitName)) || files.config == nil || files.config.Name() != configRoot || !stoppedUpgradeRoot(cgroups) {
		return nil, ErrRecoveryRequired
	}
	services := rollbackServices{units: observeRollbackUnits, groups: func(device uint64, node, helper string) ([4]uint64, error) {
		if !stoppedUpgradeRoot(cgroups) {
			return [4]uint64{}, ErrRecoveryRequired
		}
		return rollbackGroups(cgroups, device, node, helper)
	}}
	forms, err := w.reviewRollbackFormsLocked(ctx, data, opt, s, prior, rows, reviewed, historical, services.observer(data, historical, files))
	if err != nil || !stoppedUpgradeRoot(cgroups) || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	return forms, nil
}

type rollbackServices struct {
	units  func(context.Context, Plan) (rollbackUnits, error)
	groups func(uint64, string, string) ([4]uint64, error)
}

// Called only after the enclosing review has authenticated the exact
// historical bytes, rollback intent and both agent releases under DATA.
func (r rollbackServices) observer(data *os.File, historical string, files upgradeFormFiles) observeUpgradeForms {
	return func(ctx context.Context) (map[string]upgradeBackupFile, map[string]upgradeBackupFile, error) {
		var proof upgradeHistoricalProof
		if data == nil || r.units == nil || r.groups == nil || upgradeReviewExpired(ctx) || len(historical) > 128<<10 || decode([]byte(historical), &proof) != nil || files.forwarding != (proof.Installed.Forwarding != nil) {
			return nil, nil, ErrRecoveryRequired
		}
		stamp, err := lockedUpgradeDataStamp(data)
		if err != nil || stamp.Dev != proof.Host.DataDevice || stamp.Ino != proof.Host.DataInode {
			return nil, nil, ErrRecoveryRequired
		}
		intact := func() bool {
			now, err := lockedUpgradeDataStamp(data)
			return err == nil && now == stamp && !upgradeReviewExpired(ctx)
		}
		var first upgradeFormScan
		var previous rollbackUnits
		var ids [4]uint64
		for pass := range 2 {
			units, err := r.units(ctx, proof.Installed)
			if err != nil || units.bootID != proof.Generation.BootID || !intact() || pass != 0 && units != previous {
				return nil, nil, ErrRecoveryRequired
			}
			groups, err := r.groups(proof.Generation.CgroupDevice, units.nodeControl, units.helperControl)
			if err != nil || !intact() || pass != 0 && groups != ids {
				return nil, nil, ErrRecoveryRequired
			}
			if pass == 0 {
				previous, ids = units, groups
				first, err = files.scan(ctx)
				if err != nil || !intact() {
					return nil, nil, ErrRecoveryRequired
				}
			}
		}
		// Also catch a file replaced during the second service observation.
		return files.confirm(ctx, first)
	}
}
