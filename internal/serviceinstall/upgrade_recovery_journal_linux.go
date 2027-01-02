package serviceinstall

import (
	"maps"
	"reflect"
)

// A post-swap recovery can extend only the single interrupted attempt.
// Keep the original stage contents and require the publication area to be empty.
func swappedRecoveryPrefix(j *upgradeJournalSnapshot, proof upgradeHistoricalProof, reviewed, plan, last string) bool {
	dir := "0001-" + reviewed
	if j == nil || len(j.attempts) != 1 || j.attempts[0] != dir || len(j.records) != 1 {
		return false
	}
	records := j.records[dir]
	if len(records) != 8 || records["plan.json"] != plan || records["swapped.json"] == "" || hash([]byte(records["swapped.json"])) != last {
		return false
	}
	prior := upgradeReplayHistory{InstallReceiptSHA256: proof.HeadReceiptSHA256, Attempts: []upgradeReplayAttempt{}, PendingResolved: true}
	tail := upgradeInterruptedTail{NodeID: proof.NodeID, Reviewed: reviewed, Directory: dir, Proof: proof, Records: records,
		Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}
	disposition, err := classifyUpgradeInterruption(prior, tail)
	return err == nil && disposition == upgradeInspectBackups
}

func sameRecoveryJournal(full, observed *upgradeJournalSnapshot, data string, agent upgradeJournalStamp) bool {
	state, stage := data+"/service-agent", data+"/"+terminalStageName
	if full == nil || observed == nil || agent.Ino == 0 || full.stamps[state] != agent || full.stamps[stage].Ino == 0 {
		return false
	}
	compact := *full
	compact.stamps = maps.Clone(full.stamps)
	delete(compact.stamps, state)
	delete(compact.stamps, stage)
	return reflect.DeepEqual(&compact, observed)
}

func recoveryJournalExtends(root string, before, after *upgradeJournalSnapshot) bool {
	if before == nil || after == nil || len(before.attempts) != 1 || !reflect.DeepEqual(before.attempts, after.attempts) ||
		!maps.Equal(before.install, after.install) {
		return false
	}
	dir := before.attempts[0]
	active := root + "/service-upgrade/" + dir
	if before.stamps[active].Ino == 0 {
		return false
	}
	for path, old := range before.stamps {
		seen, ok := after.stamps[path]
		if !ok || seen.Dev != old.Dev || seen.Ino != old.Ino || path != active && seen != old {
			return false
		}
	}
	for name, raw := range before.records[dir] {
		if after.records[dir][name] != raw {
			return false
		}
	}
	return true
}
