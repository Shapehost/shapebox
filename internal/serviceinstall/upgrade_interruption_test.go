package serviceinstall

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// Build an actual canonical, linked prefix from the settled replay fixture.
// The last record is intentionally not a receipt, even at stage 14.
func interruptedUpgradeFixture(t *testing.T, f *upgradeFixture, n int) (upgradeReplayHistory, upgradeInterruptedTail) {
	t.Helper()
	full := upgradeReplayFixture().Attempts[1]
	records := upgradeRecords(t, f, full)
	delete(records, "receipt.json")
	for _, name := range full.Stages[n:] {
		delete(records, name+".json")
	}
	pin := hash([]byte(records["plan.json"]))
	tail := upgradeInterruptedTail{NodeID: f.a.NodeID, Reviewed: pin, Directory: "0001-" + pin,
		Proof: upgradeHistoricalProof{f.e, f.now}, Records: records, Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}
	if n >= 10 {
		tail.Reopen = upgradeMarkerPresent
		tail.Pending = upgradeMarkerPresent
	}
	return upgradeReplayHistory{f.b.FromReceiptSHA256, []upgradeReplayAttempt{}, true}, tail
}

func TestUpgradeInterruptionEveryPrefix(t *testing.T) {
	stages := upgradeReplayFixture().Attempts[1].Stages
	expected := []upgradeDisposition{upgradeInspectStaging,
		upgradeInspectAdmission, upgradeInspectAdmission,
		upgradeInspectBackups, upgradeInspectBackups, upgradeInspectBackups, upgradeInspectBackups, upgradeInspectBackups, upgradeInspectBackups,
		upgradeRetainReopened, upgradeRetainReopened, upgradeRetainReopened, upgradeRetainReopened}
	for i, name := range stages {
		t.Run(name, func(t *testing.T) {
			prior, tail := interruptedUpgradeFixture(t, newUpgradeFixture(t), i+1)
			before := maps.Clone(tail.Records)
			got, err := classifyUpgradeInterruption(prior, tail)
			if err != nil || got != expected[i] || !maps.Equal(before, tail.Records) || len(tail.Proof.Consumed) != 0 {
				t.Fatal("invalid diagnostic", got, err)
			}
			if i == 9 {
				tail.Pending = upgradeMarkerAbsent
				if got, err := classifyUpgradeInterruption(prior, tail); err != nil || got != upgradeRetainReopened {
					t.Fatal("interrupted pending write", got, err)
				}
			}
			for _, stage := range stages[:i+1] {
				key := stage + ".json"
				tail.Records[key] = ""
				refuseUpgradeInterruption(t, prior, tail)
				tail.Records[key] = before[key]
			}
		})
	}
}

func refuseUpgradeInterruption(t *testing.T, prior upgradeReplayHistory, tail upgradeInterruptedTail) {
	t.Helper()
	if got, err := classifyUpgradeInterruption(prior, tail); got != upgradeRetainUnknown || err != ErrRecoveryRequired {
		t.Fatal("ambiguous tail classified", got, err)
	}
}

func TestUpgradeInterruptionRefusals(t *testing.T) {
	for _, name := range []string{"no intent", "no scan", "unsettled prior", "missing prior", "wrong head", "wrong node", "wrong approval", "wrong directory", "unknown reopen", "unknown pending", "early pending", "early reopen", "missing reopen", "missing pending", "receipt", "rollback intent", "unknown", "gap", "changed stage", "wrong parent", "wrong binding", "noncanonical stage", "noncanonical plan", "oversized", "expired at intent", "missing consumption", "reused digest", "reused ID", "changed certificate", "changed trust", "changed manifest", "wrong class"} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			n := 7
			if name == "no intent" {
				n = 0
			}
			if name == "missing reopen" || name == "missing pending" {
				n = 11
			}
			if name == "wrong class" {
				f.a.Class = "iii"
			}
			prior, tail := interruptedUpgradeFixture(t, f, n)
			switch name {
			case "no scan":
				tail.Exhaustive = false
			case "unsettled prior":
				prior.PendingResolved = false
			case "missing prior":
				prior.Attempts = nil
			case "wrong head":
				prior.InstallReceiptSHA256 = hash(nil)
			case "wrong node":
				tail.NodeID = strings.Repeat("c", 32)
			case "wrong approval":
				tail.Reviewed = hash(nil)
				tail.Directory = "0001-" + tail.Reviewed
			case "wrong directory":
				tail.Directory = "0002-" + tail.Reviewed
			case "unknown reopen":
				tail.Reopen = 0
			case "unknown pending":
				tail.Pending = 0
			case "early pending":
				tail.Pending = upgradeMarkerPresent
			case "early reopen":
				tail.Reopen = upgradeMarkerPresent
			case "missing reopen":
				tail.Reopen = upgradeMarkerAbsent
			case "missing pending":
				tail.Pending = upgradeMarkerAbsent
			case "receipt":
				tail.Records["receipt.json"] = "{}"
			case "rollback intent":
				tail.Records["rollback_intent.json"] = "{}"
			case "unknown":
				tail.Records["unknown.json"] = "{}"
			case "gap":
				delete(tail.Records, "helper_stopped.json")
			case "changed stage", "wrong parent", "wrong binding":
				var stage upgradeJournalStage
				if !canonicalUpgradeRecord(tail.Records["swapped.json"], &stage) {
					t.Fatal("invalid fixture")
				}
				switch name {
				case "changed stage":
					stage.Stage = "staged"
				case "wrong parent":
					stage.PreviousSHA256 = hash(nil)
				case "wrong binding":
					stage.Binding.AuthorizationSHA256 = hash(nil)
				}
				tail.Records["swapped.json"] = string(upgradeJSON(t, stage))
			case "noncanonical stage":
				tail.Records["swapped.json"] += " "
			case "noncanonical plan":
				tail.Records["plan.json"] += "\n"
			case "oversized":
				tail.Records["swapped.json"] = strings.Repeat("x", maxJSON+1)
			case "expired at intent":
				tail.Proof.IntentTime = f.a.ExpiresAt
			case "missing consumption":
				tail.Proof.Consumed = nil
			case "reused digest":
				tail.Proof.Consumed[f.b.AuthorizationSHA256] = f.a.ID
			case "reused ID":
				tail.Proof.Consumed[hash(nil)] = f.a.ID
			case "changed certificate":
				tail.Proof.CertificateExpires = f.now.Add(time.Minute)
			case "changed trust":
				tail.Proof.RuntimeTrust = nil
			case "changed manifest":
				tail.Proof.Manifest.Version = "v9.9.9"
			}
			refuseUpgradeInterruption(t, prior, tail)
		})
	}
}

func TestUpgradeInterruptionAfterRollback(t *testing.T) {
	prior := upgradeReplayFixture()
	prior.Attempts = prior.Attempts[:1]
	first := prior.Attempts[0]
	f := newUpgradeFixture(t)
	f.b.FromReceiptSHA256, f.e.HeadReceiptSHA256 = first.ReceiptSHA256, first.ReceiptSHA256
	f.e.Consumed[first.Intent.AuthorizationSHA256] = first.AuthorizationID
	for _, reuse := range []string{"distinct", "digest", "id", "plan"} {
		t.Run(reuse, func(t *testing.T) {
			_, tail := interruptedUpgradeFixture(t, f, 6)
			tail.Directory = "0002-" + tail.Reviewed
			h := prior
			h.Attempts = slices.Clone(prior.Attempts)
			a := &h.Attempts[0]
			tail.Proof.Consumed = maps.Clone(f.e.Consumed)
			switch reuse {
			case "plan":
				a.DirectoryPlanSHA256 = tail.Reviewed
				a.Intent.PlanSHA256 = tail.Reviewed
				a.ReviewedPlan, a.Receipt = a.Intent, a.Intent
			case "digest":
				delete(tail.Proof.Consumed, a.Intent.AuthorizationSHA256)
				a.Intent.AuthorizationSHA256 = f.b.AuthorizationSHA256
				a.ReviewedPlan, a.Receipt = a.Intent, a.Intent
				tail.Proof.Consumed[a.Intent.AuthorizationSHA256] = a.AuthorizationID
			case "id":
				a.AuthorizationID = f.a.ID
				tail.Proof.Consumed[a.Intent.AuthorizationSHA256] = a.AuthorizationID
			}
			if reuse != "distinct" {
				refuseUpgradeInterruption(t, h, tail)
				return
			}
			before := maps.Clone(tail.Proof.Consumed)
			if got, err := classifyUpgradeInterruption(h, tail); err != nil || got != upgradeInspectBackups || !reflect.DeepEqual(before, tail.Proof.Consumed) {
				t.Fatal(got, err)
			}
		})
	}
}

func TestUpgradeInterruptionStateRisk(t *testing.T) {
	for _, test := range []struct {
		writes bool
		floor  string
		count  int
		want   upgradeDisposition
	}{
		{true, "v1.3.0", 3, upgradeInspectAdmission},
		{true, "v1.3.0", 4, upgradeRetainStateRisk},
		{true, "v1.3.0", 5, upgradeRetainStateRisk},
		{false, "v1.4.0", 6, upgradeInspectBackups},
		{false, "v1.4.0", 7, upgradeRetainStateRisk},
		{true, "v1.4.0", 10, upgradeRetainReopened},
	} {
		t.Run(fmt.Sprintf("prefix-%d", test.count), func(t *testing.T) {
			f := newUpgradeFixture(t)
			f.e.Compat.Record.HelperStartWritesState = test.writes
			f.e.Compat.Record.NodeRollbackFloor = test.floor
			archiveUpgrade(t, f, "new")
			prior, tail := interruptedUpgradeFixture(t, f, test.count)
			if got, err := classifyUpgradeInterruption(prior, tail); err != nil || got != test.want {
				t.Fatal(got, err)
			}
		})
	}
}
