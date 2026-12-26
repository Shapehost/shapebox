package serviceinstall

import (
	"encoding/json"
	"os"
	"reflect"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The caller authenticates the settled history, pins the pending marker and
// holds DATA throughout the active attempt. This check only prepares bytes
// for publication after the controlled start. It cannot authorize a restart.
func nodeStartedRecord(data *os.File, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan) (string, []byte, error) {
	return nextStartRecord(data, authenticated, proof, plan, 10)
}

func nextStartRecord(data *os.File, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, next int) (string, []byte, error) {
	return checkStartPrefix(data, authenticated, proof, plan, next, false)
}

// For rollback, compare the already durable intent against the same
// authenticated forward chain. Never return bytes to append on that path.
func checkStartPrefix(data *os.File, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, next int, rollback bool) (string, []byte, error) {
	installed := proof.Installed
	if data == nil || authenticated == nil || data.Name() != proof.Host.DataDir || data.Name() != installed.Config.Installer.DataDir {
		return "", nil, ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil || root.Dev != proof.Host.DataDevice || root.Ino != proof.Host.DataInode ||
		root.Dev != installed.Snapshot.DataDevice || root.Ino != installed.Snapshot.DataInode {
		return "", nil, ErrRecoveryRequired
	}
	current, err := scanUpgradeRecords(data)
	if err != nil || len(current.attempts) == 0 || !reflect.DeepEqual(current, authenticated) {
		return "", nil, ErrRecoveryRequired
	}
	last := len(current.attempts) - 1
	dir := current.attempts[last]
	records := current.records[dir]
	raw, err := json.Marshal(plan)
	if err != nil || plan.Version != 1 || records["plan.json"] != string(raw) || hash(raw) != dir[5:] {
		return "", nil, ErrRecoveryRequired
	}
	reviewed := dir[5:]
	b := plan.Binding
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || validateUpgradePlanAuthority(b, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil {
		return "", nil, ErrRecoveryRequired
	}
	if _, ok := upgradedPlan(installed, proof.Manifest); !ok {
		return "", nil, ErrRecoveryRequired
	}
	prior := *current
	prior.attempts = current.attempts[:last]
	if !prior.readyForFreeze(proof.upgradePlanEvidence, b) {
		return "", nil, ErrRecoveryRequired
	}
	for _, earlier := range prior.attempts {
		if earlier[5:] == reviewed {
			return "", nil, ErrRecoveryRequired
		}
	}

	stages := upgradegrant.CompletedStages()

	expected := next + 1
	if rollback {
		if upgradeRollbackPredecessor(next) == "" {
			return "", nil, ErrRecoveryRequired
		}
		expected++
	}
	if next < 0 || next > 10 || len(records) != expected || len(stages) != 13 ||
		stages[0] != "intent" || stages[1] != "staged" ||
		stages[2] != "admission_closed" || stages[3] != "helper_quiescent" || stages[4] != "helper_stopped" ||
		stages[5] != "swap_intent" || stages[6] != "swapped" || stages[7] != "helper_started" || stages[8] != "helper_verified" ||
		stages[9] != "admission_reopen_intent" || stages[10] != "node_started" {
		return "", nil, ErrRecoveryRequired
	}
	binding := upgradeReplayBinding{FromReceiptSHA256: b.FromReceiptSHA256, PlanSHA256: reviewed, AuthorizationSHA256: b.AuthorizationSHA256}
	prev := reviewed
	for _, name := range stages[:next] {
		var stage upgradeJournalStage
		record := records[name+".json"]
		if !canonicalUpgradeRecord(record, &stage) || stage != (upgradeJournalStage{name, binding, prev}) {
			return "", nil, ErrRecoveryRequired
		}
		prev = hash([]byte(record))
	}
	if rollback {
		var intent upgradeJournalStage
		if !canonicalUpgradeRecord(records["rollback_intent.json"], &intent) || intent != (upgradeJournalStage{"rollback_intent", binding, prev}) {
			return "", nil, ErrRecoveryRequired
		}
		if end, err := lockedUpgradeDataStamp(data); err != nil || end != root {
			return "", nil, ErrRecoveryRequired
		}
		return dir, nil, nil
	}
	raw, err = json.Marshal(upgradeJournalStage{stages[next], binding, prev})
	if err != nil || int64(len(raw)) > current.remaining {
		return "", nil, ErrRecoveryRequired
	}
	if end, err := lockedUpgradeDataStamp(data); err != nil || end != root {
		return "", nil, ErrRecoveryRequired
	}
	return dir, raw, nil
}
