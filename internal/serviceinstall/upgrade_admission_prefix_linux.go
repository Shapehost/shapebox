package serviceinstall

import (
	"os"
	"path/filepath"
)

// Before stopping the node, require the active writer's staged attempt to
// extend settled history and leave enough space for the remaining journal.
func stagedAdmission(data *os.File, before *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan) (*upgradeJournalSnapshot, error) {
	return liveAdmissionPrefix(data, before, proof, plan, 2)
}

func liveAdmissionPrefix(data *os.File, before *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, next int) (*upgradeJournalSnapshot, error) {
	if data == nil || before == nil || (next != 1 && next != 2) {
		return nil, ErrRecoveryRequired
	}
	current, err := scanUpgradeJournal(data, nil)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	prefix := freezePrefix{data: data, journal: current}
	if !prefix.extendsLive(before) {
		return nil, ErrRecoveryRequired
	}
	// The scan belongs to this call. Retain only the stamps tracked by
	// scanUpgradeRecords for the subsequent append.
	delete(current.stamps, filepath.Join(data.Name(), "service-agent"))
	delete(current.stamps, filepath.Join(data.Name(), terminalStageName))
	_, raw, err := nextStartRecord(data, current, proof, plan, next)
	var closed upgradeJournalStage
	if err != nil || !canonicalUpgradeRecord(string(raw), &closed) || !roomForStart(current.remaining, raw, closed, next) {
		return nil, ErrRecoveryRequired
	}
	return current, nil
}
