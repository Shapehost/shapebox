package serviceinstall

import (
	"context"
	"os"
	"reflect"
)

// Only the active writer can enter from swap_intent. Reconstruction of
// an interrupted prefix belongs to recovery, even when all live bytes match.
func applyUpgradeSwap(ctx context.Context, roots *upgradeServiceRoots, files upgradeFormFiles, before upgradeFormScan, in upgradeCompletionInput, proof upgradeHistoricalProof, plan upgradeJournalPlan, installed Plan, authenticated *upgradeJournalSnapshot, check func(context.Context) error) (upgradeFormScan, *upgradeJournalSnapshot, rollbackUnits, error) {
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
	if err != nil || stopped.bootID != proof.Generation.BootID {
		return zero, nil, rollbackUnits{}, ErrRecoveryRequired
	}
	stable := func(step context.Context) error {
		if !in.stage.intact() || check(step) != nil {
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
	after, err := swapUpgradeFiles(ctx, roots, files, before, replacements, intent.Binding.PlanSHA256, prefix, (*os.File).Sync)
	if err != nil {
		return zero, nil, rollbackUnits{}, ErrRecoveryRequired
	}
	confirm := func(step context.Context) error {
		if stable(step) != nil {
			return ErrRecoveryRequired
		}
		_, _, e := files.confirm(step, after)
		return e
	}
	if reloadUpgradeSwap(ctx, installed, stopped, func(step context.Context) error {
		if prefix(step) != nil {
			return ErrRecoveryRequired
		}
		_, _, e := files.confirm(step, after)
		return e
	}) != nil {
		return zero, nil, rollbackUnits{}, ErrRecoveryRequired
	}
	advanced, err := recordSwapped(ctx, in.stage, authenticated, proof, plan, confirm, (*os.File).Sync)
	if err != nil {
		return zero, nil, rollbackUnits{}, ErrRecoveryRequired
	}
	return after, advanced, stopped, nil
}
