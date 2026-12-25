package machines

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestCompletedUpgradeRetryReceipt(t *testing.T) {
	hash := func(s string) string { return upgradeHistoryHash([]byte(s)) }
	r := upgradeReportRetry{Authorization: hash("authorization"), Plan: hash("plan"), Outcome: "completed"}
	receipt := upgradegrant.JournalReceipt{
		Binding: upgradegrant.ReplayBinding{FromReceiptSHA256: hash("previous"), PlanSHA256: r.Plan, AuthorizationSHA256: r.Authorization},
		Stages:  upgradegrant.CompletedStages(), LastStageSHA256: hash("last"), Outcome: r.Outcome,
	}
	encode := func(value upgradegrant.JournalReceipt) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := encode(receipt)
	r.Receipt = upgradeHistoryHash(raw)
	if !r.matches(raw) {
		t.Fatal("exact receipt rejected")
	}
	for name, change := range map[string]func(*upgradeReportRetry){
		"authorization": func(v *upgradeReportRetry) { v.Authorization = hash("other") },
		"plan":          func(v *upgradeReportRetry) { v.Plan = hash("other") },
		"receipt":       func(v *upgradeReportRetry) { v.Receipt = hash("other") },
		"outcome":       func(v *upgradeReportRetry) { v.Outcome = "rolled_back" },
	} {
		bad := r
		change(&bad)
		if bad.matches(raw) {
			t.Errorf("accepted changed %s", name)
		}
	}
	// Recompute the digest even for invalid bytes. Digest equality alone
	// cannot establish the canonical bindings of a terminal receipt.
	refuse := func(name string, bad []byte) {
		t.Helper()
		v := r
		v.Receipt = upgradeHistoryHash(bad)
		if v.matches(bad) {
			t.Errorf("accepted %s", name)
		}
	}
	refuse("alias", bytes.Replace(raw, []byte(`"Outcome"`), []byte(`"outcome"`), 1))
	refuse("duplicate", append([]byte(`{"Outcome":"completed",`), raw[1:]...))
	refuse("null completion", append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"completion":null}`)...))
	refuse("partial completion", append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"completion":{}}`)...))
	refuse("extra field", append([]byte(`{"other":true,`), raw[1:]...))
	refuse("trailing bytes", append(bytes.Clone(raw), ' '))
	refuse("oversize", bytes.Repeat([]byte("x"), 16385))
	bad := receipt
	bad.Stages = bad.Stages[:len(bad.Stages)-1]
	refuse("interrupted", encode(bad))
	bad = receipt
	bad.LastStageSHA256 = ""
	refuse("missing stage digest", encode(bad))
	bad = receipt
	bad.Binding.FromReceiptSHA256 = ""
	refuse("missing predecessor", encode(bad))
	bad = receipt
	bad.Outcome = "rolled_back"
	refuse("different terminal outcome", encode(bad))
}
