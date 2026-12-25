package serviceinstall

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Keep the exact prefix observed by the active writer. The generation
// comes from the verified helper. No heartbeat or node health is implied.
func (e upgradeCompletionEvidence) unverified(records map[string]string) ([]byte, error) {
	n := len(e.times)
	if (n != 10 && n != 11) || len(records) != n+1 || e.observed.IsZero() || e.observed.Location() != time.UTC || e.observed.Year() < 1 || e.observed.Year() > 9999 || e.times[n-1].After(e.observed) || !e.pins.matches(e.proof.upgradePlanEvidence) {
		return nil, ErrRecoveryRequired
	}
	if _, _, ok := e.pins.target(e.proof.upgradePlanEvidence, e.initial); !ok {
		return nil, ErrRecoveryRequired
	}
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(records["plan.json"], &plan) || plan.Version != 1 || e.target.Size != plan.Binding.TargetAgentSize || e.proof.IntentTime.Before(plan.Authorization.Payload.IssuedAt) {
		return nil, ErrRecoveryRequired
	}
	b := plan.Binding
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || validateUpgradePlanAuthority(b, auth, e.proof.upgradePlanEvidence, e.proof.IntentTime) != nil {
		return nil, ErrRecoveryRequired
	}
	prev := hash([]byte(records["plan.json"]))
	binding := upgradeReplayBinding{FromReceiptSHA256: b.FromReceiptSHA256, PlanSHA256: prev, AuthorizationSHA256: b.AuthorizationSHA256}
	stages := upgradegrant.CompletedStages()[:n]
	for _, name := range stages {
		raw := records[name+".json"]
		var stage upgradeJournalStage
		if !canonicalUpgradeRecord(raw, &stage) || stage.Stage != name || stage.Binding != binding || stage.PreviousSHA256 != prev {
			return nil, ErrRecoveryRequired
		}
		prev = hash([]byte(raw))
	}
	c, err := e.replacementEvidence(records, b)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	receipt := upgradegrant.UnverifiedReceipt{Binding: binding, Stages: stages, LastStageSHA256: prev, Outcome: "node_unverified", Evidence: *c}
	if !receipt.Valid() || !e.proof.matchesCompletion(b, c) {
		return nil, ErrRecoveryRequired
	}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) > 16<<10 {
		return nil, ErrRecoveryRequired
	}
	return raw, nil
}

// Preserve the pending marker and any agent acknowledgement. Consume
// the writer even on failure. Only the operator can reconcile this tail.
func (r *nodeStartRecord) recordUnverified(ctx context.Context, e upgradeCompletionEvidence, check func(context.Context) error, syncFile func(*os.File) error) error {
	if r == nil {
		return ErrRecoveryRequired
	}
	defer func() { r.failed = true }()
	if check == nil || syncFile == nil || r.verified != nil || r.completed != nil || r.receipt != nil || r.verify(ctx) != nil || (r.file != nil) != (len(e.times) == 11) {
		return ErrRecoveryRequired
	}
	records := r.journal.records[r.attempt]
	if r.file != nil && records[nodeStartedName] != string(r.raw) {
		return ErrRecoveryRequired
	}
	raw, err := e.unverified(records)
	if err != nil || int64(len(raw)) > r.journal.remaining || check(ctx) != nil || r.verify(ctx) != nil {
		return ErrRecoveryRequired
	}
	if appendStartFile(r.dir, r.journal, r.attempt, "receipt.json", raw, &r.receipt, syncFile) != nil || r.verify(ctx) != nil || check(ctx) != nil || r.verify(ctx) != nil {
		return ErrRecoveryRequired
	}
	return nil
}
