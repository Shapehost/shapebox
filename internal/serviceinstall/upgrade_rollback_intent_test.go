package serviceinstall

import (
	"maps"
	"testing"
)

func addRollbackIntent(t *testing.T, tail upgradeInterruptedTail, last string) {
	t.Helper()
	var stage upgradeJournalStage
	raw := tail.Records[last+".json"]
	if !canonicalUpgradeRecord(raw, &stage) {
		t.Fatal("missing predecessor")
	}
	tail.Records["rollback_intent.json"] = string(upgradeJSON(t, upgradeJournalStage{
		Stage: "rollback_intent", Binding: stage.Binding, PreviousSHA256: hash([]byte(raw)),
	}))
}

func TestUpgradeRollbackIntent(t *testing.T) {
	for _, name := range []string{"valid", "early", "reopened", "pending", "unknown reopen", "incomplete", "receipt", "rollback failed", "gap", "helper writes", "target floor", "wrong link", "wrong grant", "wrong plan", "wrong head", "wrong stage", "noncanonical", "empty"} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			n := 7
			switch name {
			case "early":
				n = 5
			case "reopened":
				n = 10
			case "helper writes":
				f.e.Compat.Record.HelperStartWritesState = true
			case "target floor":
				f.e.Compat.Record.NodeRollbackFloor = "v1.4.0"
			}
			archiveUpgrade(t, f, "new")
			prior, tail := interruptedUpgradeFixture(t, f, n)
			addRollbackIntent(t, tail, upgradeReplayFixture().Attempts[1].Stages[n-1])
			const key = "rollback_intent.json"
			var r upgradeJournalStage
			if !canonicalUpgradeRecord(tail.Records[key], &r) {
				t.Fatal("invalid fixture")
			}
			switch name {
			case "pending":
				tail.Pending = upgradeMarkerPresent
			case "unknown reopen":
				tail.Reopen = 0
			case "incomplete":
				tail.Exhaustive = false
			case "receipt":
				tail.Records["receipt.json"] = "{}"
			case "rollback failed":
				tail.Records["rollback_failed.json"] = "{}"
			case "gap":
				delete(tail.Records, "staged.json")
			case "wrong link":
				r.PreviousSHA256 = hash([]byte(tail.Records["swap_intent.json"]))
			case "wrong grant":
				r.Binding.AuthorizationSHA256 = hash([]byte("other grant"))
			case "wrong plan":
				r.Binding.PlanSHA256 = hash([]byte("other plan"))
			case "wrong head":
				r.Binding.FromReceiptSHA256 = hash([]byte("other head"))
			case "wrong stage":
				r.Stage = "rolled_back"
			}
			tail.Records[key] = string(upgradeJSON(t, r))
			if name == "noncanonical" {
				tail.Records[key] += " "
			}
			if name == "empty" {
				tail.Records[key] = ""
			}
			before := maps.Clone(tail.Records)
			refuseUpgradeInterruption(t, prior, tail)
			err := checkUpgradeRollbackIntent(prior, tail)
			if (name == "valid" && err != nil) || (name != "valid" && err != ErrRecoveryRequired) || !maps.Equal(before, tail.Records) {
				t.Fatal("unexpected rollback review or mutated journal", err)
			}
		})
	}
}
