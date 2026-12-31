package serviceinstall

import "maps"

// The caller supplies independently protected, complete snapshots of the
// replaced files and their backups, not paths to read or a recovery journal.
// The exclusively staged release has no predecessor at its destination.
type upgradeBackupFile struct {
	body           string
	mode, uid, gid uint32
}

// During forward progress only the swap gap admits a mixture. A known form says
// nothing about the order of writes, service ownership or permission to roll
// back. A partial result must never survive a failed comparison.
func inspectUpgradeBackupForms(prior upgradeReplayHistory, tail upgradeInterruptedTail, initial upgradeInitialInstall, backups, live map[string]upgradeBackupFile) (map[string]bool, error) {
	disposition, err := classifyUpgradeInterruption(prior, tail)
	if err != nil || disposition != upgradeInspectBackups {
		return nil, ErrRecoveryRequired
	}
	return compareUpgradeForms(tail, initial, backups, live, false)
}

// A rollback intent only describes an attempted return to the original
// forms. Verify its exact predecessor before considering any mixed state.
// The forward reader must continue to reject this extra record.
func checkUpgradeRollbackIntent(prior upgradeReplayHistory, tail upgradeInterruptedTail) error {
	var intent, previous upgradeJournalStage
	// Exclude the plan and the rollback intent from the forward count.
	predecessor := upgradeRollbackPredecessor(len(tail.Records) - 2)
	if predecessor == "" || !canonicalUpgradeRecord(tail.Records["rollback_intent.json"], &intent) || intent.Stage != "rollback_intent" {
		return ErrRecoveryRequired
	}
	tail.Records = maps.Clone(tail.Records)
	delete(tail.Records, "rollback_intent.json")
	disposition, err := classifyUpgradeInterruption(prior, tail)
	if err != nil || disposition != upgradeInspectBackups {
		return ErrRecoveryRequired
	}
	// Stage 8 can fail before the swapped record is durable.
	raw := tail.Records[predecessor+".json"]
	if !canonicalUpgradeRecord(raw, &previous) || intent.Binding != previous.Binding || intent.PreviousSHA256 != hash([]byte(raw)) {
		return ErrRecoveryRequired
	}
	return nil
}

func inspectUpgradeRollbackForms(prior upgradeReplayHistory, tail upgradeInterruptedTail, initial upgradeInitialInstall, backups, live map[string]upgradeBackupFile) (map[string]bool, error) {
	if checkUpgradeRollbackIntent(prior, tail) != nil {
		return nil, ErrRecoveryRequired
	}
	return compareUpgradeForms(tail, initial, backups, live, true)
}

// A true entry identifies a replacement still present. Even a fully
// restored live inventory must retain every independently verified backup.
func compareUpgradeForms(tail upgradeInterruptedTail, initial upgradeInitialInstall, backups, live map[string]upgradeBackupFile, rollingBack bool) (map[string]bool, error) {
	return compareUpgradeFileRecords(tail.Proof, tail.Records, initial, backups, live, rollingBack)
}

// Shared by interruption review and the verified completed head. A completed
// attempt must additionally match the replacement form at every path.
func compareUpgradeFileRecords(proof upgradeHistoricalProof, records map[string]string, initial upgradeInitialInstall, backups, live map[string]upgradeBackupFile, rollingBack bool) (map[string]bool, error) {
	from := proof.Installed
	to, ok := upgradedPlan(from, proof.Manifest)
	if !ok {
		return nil, ErrRecoveryRequired
	}
	oldPreflight, newPreflight, ok := upgradedPreflights(from, to, initial)
	if !ok {
		return nil, ErrRecoveryRequired
	}
	return compareDerivedUpgradeFiles(from, to, oldPreflight, newPreflight, records, backups, live, rollingBack)
}

// Use only the plans and preflights derived for this observation. A live
// originals scan needs the same pair before opening the files it compares.
func compareDerivedUpgradeFiles(from, to Plan, oldPreflight, newPreflight []byte, records map[string]string, backups, live map[string]upgradeBackupFile, rollingBack bool) (map[string]bool, error) {
	units := installationUnits(from)
	if len(backups) != len(units)+1 || len(live) != len(backups) {
		return nil, ErrRecoveryRequired
	}
	_, intent := records["swap_intent.json"]
	_, swapped := records["swapped.json"]
	updated := make(map[string]bool, len(live))
	check := func(path string, old, replacement []byte, mode uint32) bool {
		before := upgradeBackupFile{body: string(old), mode: mode}
		after := upgradeBackupFile{body: string(replacement), mode: mode}
		if before == after || backups[path] != before || (live[path] != before && live[path] != after) {
			return false
		}
		changed := live[path] == after
		if (!intent && changed) || (swapped && !rollingBack && !changed) {
			return false
		}
		updated[path] = changed
		return true
	}
	for _, unit := range units {
		path := unitPath(unit)
		before, oldOK := InstalledFileBytes(from, path)
		after, newOK := InstalledFileBytes(to, path)
		if !oldOK || !newOK || !check(path, before, after, 0644) {
			return nil, ErrRecoveryRequired
		}
	}
	if !check(configRoot+"/preflight.json", oldPreflight, newPreflight, 0600) {
		return nil, ErrRecoveryRequired
	}
	return updated, nil
}
