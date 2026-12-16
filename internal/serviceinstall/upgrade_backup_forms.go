package serviceinstall

// The caller supplies independently protected, complete snapshots of the
// replaced files and their backups, not paths to read or a recovery journal.
// The exclusively staged release has no predecessor at its destination.
type upgradeBackupFile struct {
	body           string
	mode, uid, gid uint32
}

// Only the gap between swap_intent and swapped admits a mixture. A known form says
// nothing about the order of writes, service ownership or permission to roll
// back. A partial result must never survive a failed comparison.
func inspectUpgradeBackupForms(prior upgradeReplayHistory, tail upgradeInterruptedTail, initial upgradeInitialInstall, backups, live map[string]upgradeBackupFile) (map[string]bool, error) {
	disposition, err := classifyUpgradeInterruption(prior, tail)
	if err != nil || disposition != upgradeInspectBackups {
		return nil, ErrRecoveryRequired
	}
	from := tail.Proof.Installed
	to, ok := upgradedPlan(from, tail.Proof.Manifest)
	if !ok {
		return nil, ErrRecoveryRequired
	}
	oldPreflight, newPreflight, ok := upgradedPreflights(from, to, initial)
	units := installationUnits(from)
	if !ok || len(backups) != len(units)+1 || len(live) != len(backups) {
		return nil, ErrRecoveryRequired
	}
	_, intent := tail.Records["swap_intent.json"]
	_, swapped := tail.Records["swapped.json"]
	updated := make(map[string]bool, len(live))
	check := func(path string, old, replacement []byte, mode uint32) bool {
		before := upgradeBackupFile{body: string(old), mode: mode}
		after := upgradeBackupFile{body: string(replacement), mode: mode}
		if before == after || backups[path] != before || (live[path] != before && live[path] != after) {
			return false
		}
		changed := live[path] == after
		if (!intent && changed) || (swapped && !changed) {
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
