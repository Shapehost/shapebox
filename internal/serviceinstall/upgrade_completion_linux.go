package serviceinstall

import (
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The caller holds the authenticated attempt and supplies the stage times
// observed during this apply. The linked records themselves carry no times.
// The generation, live scan and verified executable must remain pinned
// through publication. No path in the journal selects an object to open.
type upgradeCompletionEvidence struct {
	proof      upgradeHistoricalProof
	pins       upgradeHistoryPins
	initial    upgradeInitialInstall
	target     upgradeJournalStamp
	forms      upgradeFormScan
	generation string
	times      []time.Time
	observed   time.Time
}

// build projects both final records before the first append. Replay the
// candidate as one complete attempt without advancing the caller's history.
func (e upgradeCompletionEvidence) build(records map[string]string) (completed, receipt []byte, err error) {
	stages := upgradegrant.CompletedStages()
	// One plan plus all stages except completed.
	if len(records) != len(stages) || len(e.times) != len(stages) ||
		e.observed.IsZero() || e.observed.Location() != time.UTC || e.observed.Year() < 1 || e.observed.Year() > 9999 ||
		e.times[len(stages)-1].After(e.observed) || !validHash(e.generation) {
		return nil, nil, ErrRecoveryRequired
	}
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(records["plan.json"], &plan) || plan.Version != 1 ||
		len(records[nodeVerifiedName]) == 0 || len(records[nodeVerifiedName]) > maxJSON ||
		e.target.Size != plan.Binding.TargetAgentSize {
		return nil, nil, ErrRecoveryRequired
	}
	b := plan.Binding
	binding := upgradeReplayBinding{
		FromReceiptSHA256: b.FromReceiptSHA256, PlanSHA256: hash([]byte(records["plan.json"])),
		AuthorizationSHA256: b.AuthorizationSHA256,
	}
	completed, err = json.Marshal(upgradeJournalStage{"completed", binding, hash([]byte(records[nodeVerifiedName]))})
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	c, err := e.replacementEvidence(records, b, false)
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	r := upgradeJournalReceipt{
		Binding: binding, Stages: stages, LastStageSHA256: hash(completed),
		Outcome: "completed", Completion: c,
	}
	if compareCompletionFiles(r, e.target, e.forms, e.generation, b.TargetAgentSHA256) != nil {
		return nil, nil, ErrRecoveryRequired
	}
	receipt, err = json.Marshal(r)
	if err != nil || len(receipt) > 16<<10 {
		return nil, nil, ErrRecoveryRequired
	}
	candidate := maps.Clone(records)
	candidate["completed.json"], candidate["receipt.json"] = string(completed), string(receipt)
	inv := upgradeInventory{
		NodeID:  e.proof.NodeID,
		History: map[string]upgradeHistoricalProof{e.proof.HeadReceiptSHA256: e.proof},
	}
	attempt, err := inv.verifyRecords(candidate)
	if err != nil || !e.pins.advance(e.proof, attempt, e.initial, b.ManifestSHA256) {
		return nil, nil, ErrRecoveryRequired
	}
	return completed, receipt, nil
}

// Both verified and unverified outcomes describe the same installed
// replacements. Only the completed path can advance the source history.
func (e upgradeCompletionEvidence) replacementEvidence(records map[string]string, b upgradePlanBinding, restored bool) (*upgradegrant.Completion, error) {
	c := &upgradegrant.Completion{
		Version: 1, Class: "ii", Ready: "not_claimed",
		FromManifestSHA256: e.pins.manifestSHA256, ToManifestSHA256: b.ManifestSHA256,
		FromGenerationSHA256: b.GenerationSHA256, ToGenerationSHA256: e.generation,
		StageTimes: slices.Clone(e.times),
	}
	live := e.forms.files[1]
	if _, err := compareUpgradeFileRecords(e.proof, records, e.initial, e.forms.files[0], live, restored); err != nil || restored && !maps.Equal(live, e.forms.files[0]) {
		return nil, ErrRecoveryRequired
	}
	if len(live) != 3 && len(live) != 4 {
		return nil, ErrRecoveryRequired
	}
	for _, path := range slices.Sorted(maps.Keys(live)) {
		file, stamp := live[path], e.forms.stamps[1][path]
		if len(file.body) == 0 || len(file.body) > maxJSON {
			return nil, ErrRecoveryRequired
		}
		c.Files = append(c.Files, upgradegrant.ReceiptFile{
			Path: path, SHA256: hash([]byte(file.body)), Device: stamp.Dev, Inode: stamp.Ino,
			Mode: file.mode, UID: file.uid, GID: file.gid,
		})
	}
	c.Files = append(c.Files, upgradegrant.ReceiptFile{
		Path: releaseRoot + "/releases/" + b.TargetAgentSHA256 + "/node-agent", SHA256: b.TargetAgentSHA256,
		Device: e.target.Dev, Inode: e.target.Ino, Mode: 0555,
	})
	return c, nil
}
