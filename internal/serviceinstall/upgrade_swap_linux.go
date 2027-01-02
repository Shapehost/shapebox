package serviceinstall

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"reflect"
)

// Only the active writer can enter from swap_intent. Reconstruction of
// an interrupted prefix belongs to recovery, even when all live bytes match.
func applyUpgradeSwap(ctx context.Context, roots *upgradeServiceRoots, files upgradeFormFiles, before upgradeFormScan, in upgradeCompletionInput, proof upgradeHistoricalProof, plan upgradeJournalPlan, installed Plan, authenticated *upgradeJournalSnapshot, check, revalidate func(context.Context) error, restart func(context.Context, *restoredSwap, rollbackUnits) error) (upgradeFormScan, *upgradeJournalSnapshot, rollbackUnits, error) {
	var zero upgradeFormScan
	_, raw, err := nextStartRecord(roots.data, authenticated, proof, plan, 6)
	var intent upgradeJournalStage
	if err != nil || !canonicalUpgradeRecord(string(raw), &intent) || !roomForStart(authenticated.remaining, raw, intent, 6) || !in.stage.intact() || check(ctx) != nil {
		return zero, nil, rollbackUnits{}, ErrRecoveryRequired
	}
	_, preflight, ok := upgradedPreflights(proof.Installed, installed, in.initial)
	if !ok {
		return zero, nil, rollbackUnits{}, ErrRecoveryRequired
	}
	replacements := map[string]upgradeBackupFile{configRoot + "/preflight.json": {body: string(preflight), mode: 0600}}
	for _, unit := range installationUnits(installed) {
		path := unitPath(unit)
		body, ok := InstalledFileBytes(installed, path)
		if !ok {
			return zero, nil, rollbackUnits{}, ErrRecoveryRequired
		}
		replacements[path] = upgradeBackupFile{body: string(body), mode: 0644}
	}
	stopped, err := observeRollbackUnits(ctx, installed)
	if err != nil || stopped.bootID != proof.Generation.BootID || installed.Config.Installer.EnableService || checkDisabledUpgrade(ctx) != nil {
		return zero, nil, rollbackUnits{}, ErrRecoveryRequired
	}
	stable := func(step context.Context) error {
		if !in.stage.intact() || check(step) != nil || checkDisabledUpgrade(step) != nil {
			return ErrRecoveryRequired
		}
		current, e := observeRollbackUnits(step, installed)
		if e != nil || current != stopped {
			return ErrRecoveryRequired
		}
		return nil
	}
	prefix := func(step context.Context) error {
		if stable(step) != nil {
			return ErrRecoveryRequired
		}
		live, e := scanUpgradeRecords(roots.data)
		if e != nil || !reflect.DeepEqual(live, authenticated) {
			return ErrRecoveryRequired
		}
		return nil
	}
	// Only failures before attempting the swapped append can take this
	// branch. Never reconstruct authority from a newly observed journal.
	failedSwap := func() (upgradeFormScan, *upgradeJournalSnapshot, rollbackUnits, error) {
		// Even a healthy source helper leaves the node drained. A rollback
		// never returns a forward snapshot or authorizes another dispatch.
		restored, restoreErr := restoreStoppedSwap(ctx, roots, files, before, in, proof, plan, authenticated, stopped, stable, revalidate, installedSwapReload())
		if restoreErr == nil && restart != nil {
			_ = restart(ctx, restored, stopped)
		}
		return zero, nil, rollbackUnits{}, ErrRecoveryRequired
	}
	after, err := swapUpgradeFiles(ctx, roots, files, before, replacements, intent.Binding.PlanSHA256, prefix, (*os.File).Sync)
	if err != nil {
		return failedSwap()
	}
	confirm := func(step context.Context) error {
		if stable(step) != nil {
			return ErrRecoveryRequired
		}
		_, _, e := files.confirm(step, after)
		return e
	}
	manager := installedSwapReload()
	reload := manager.reload
	dispatched := false
	manager.reload = func(step context.Context) error {
		dispatched = true
		return reload(step)
	}
	if manager.run(ctx, installed, stopped, func(step context.Context) error {
		if prefix(step) != nil {
			return ErrRecoveryRequired
		}
		_, _, e := files.confirm(step, after)
		return e
	}) != nil {
		// A lost manager reply cannot justify a competing reload.
		if dispatched {
			return zero, nil, rollbackUnits{}, ErrRecoveryRequired
		}
		return failedSwap()
	}
	advanced, err := recordSwapped(ctx, in.stage, authenticated, proof, plan, confirm, (*os.File).Sync)
	if err != nil {
		return zero, nil, rollbackUnits{}, ErrRecoveryRequired
	}
	return after, advanced, stopped, nil
}

// A partial rename sequence may change the live directories. Backups must
// retain their original identities and every live path must be a known form.
func (f upgradeFormFiles) rollbackSwapReview(ctx context.Context, before upgradeFormScan, proof upgradeHistoricalProof, records map[string]string, initial upgradeInitialInstall) (upgradeFormScan, func(context.Context) error, error) {
	live, err := f.scan(ctx)
	if err != nil || live.dirs[0] != before.dirs[0] || !maps.Equal(live.stamps[0], before.stamps[0]) || !maps.Equal(live.files[0], before.files[0]) {
		return upgradeFormScan{}, nil, ErrRecoveryRequired
	}
	if _, err := compareUpgradeFileRecords(proof, records, initial, live.files[0], live.files[1], false); err != nil {
		return upgradeFormScan{}, nil, ErrRecoveryRequired
	}
	suffix := ".upgrade-" + hash([]byte(records["plan.json"]))
	confirm := func(step context.Context) error {
		for path := range live.files[1] {
			dir := f.units
			if filepath.Dir(path) == configRoot {
				dir = f.config
			}
			if !upgradeAgentRecordAbsent(dir, filepath.Base(path)+suffix) {
				return ErrRecoveryRequired
			}
		}
		_, _, err := f.confirm(step, live)
		return err
	}
	if confirm(ctx) != nil {
		return upgradeFormScan{}, nil, ErrRecoveryRequired
	}
	return live, confirm, nil
}
