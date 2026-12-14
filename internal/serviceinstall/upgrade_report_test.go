package serviceinstall

import (
	"errors"
	"maps"
	"strings"
	"testing"
)

func TestUpgradeReportComparison(t *testing.T) {
	f := newUpgradeFixture(t)
	node := f.a.NodeID
	inv := upgradeInventory{NodeID: node, History: map[string]upgradeHistoricalProof{f.b.FromReceiptSHA256: {f.e, f.now}}}
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	auth := f.sign(t)
	head := hash([]byte(records["receipt.json"]))
	plan := hash([]byte(records["plan.json"]))
	pending := `{"plan_sha256":"` + plan + `","authorization_sha256":"` + hash(auth) + `"}`
	part := strings.TrimSuffix(pending, "}") + `,"receipt_sha256":"` + head + `"`
	raw := part + `,"outcome":"completed"}`
	boundary := raw + strings.Repeat(" ", (16<<10)-len(raw))
	if _, err := parseUpgradeReport([]byte(boundary)); err != nil {
		t.Fatal(err)
	}
	if _, err := parseUpgradeReport([]byte(boundary + " ")); err == nil {
		t.Fatal("oversized capability")
	}
	if err := inv.compareUpgradeReport([]byte(raw), node, head, auth, records); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{pending, strings.Replace(raw, "completed", "rolled_back", 1), strings.Replace(raw, "completed", "node_unverified", 1), strings.Replace(raw, "completed", "rollback_failed", 1)} {
		if _, err := parseUpgradeReport([]byte(s)); err != nil {
			t.Fatal(err)
		}
		if inv.compareUpgradeReport([]byte(s), node, head, auth, records) == nil {
			t.Fatal("non-completion")
		}
	}
	for name, bad := range map[string]string{
		"empty": "", "array": "[]", "null": "null", "trailing": raw + "{}", "torn": raw[:len(raw)-1],
		"missing outcome": part + "}", "missing receipt": strings.TrimSuffix(pending, "}") + `,"outcome":"completed"}`,
		"unknown": `{"extra":"x",` + raw[1:], "alias": strings.Replace(raw, "plan_sha256", "Plan_sha256", 1),
		"duplicate":  `{"pl\u0061n_sha256":"` + plan + `",` + raw[1:],
		"null value": part + `,"outcome":null}`, "numeric": part + `,"outcome":1}`,
		"bad outcome": strings.Replace(raw, "completed", "ready", 1), "oversize": raw + strings.Repeat(" ", 16<<10),
		"bad authorization": strings.Replace(raw, hash(auth), "bad", 1), "upper plan": strings.Replace(raw, plan, strings.ToUpper(plan), 1),
		"short receipt": strings.Replace(raw, head, head[:63], 1),
	} {
		t.Run(name, func(t *testing.T) {
			if r, err := parseUpgradeReport([]byte(bad)); !errors.Is(err, ErrRecoveryRequired) || r != (upgradeReport{}) {
				t.Fatal("accepted malformed report")
			}
		})
	}
	for _, digest := range []string{plan, head, hash(auth)} {
		if inv.compareUpgradeReport([]byte(strings.Replace(raw, digest, hash(nil), 1)), node, head, auth, records) == nil {
			t.Fatal("accepted substituted digest")
		}
	}
	bad := maps.Clone(records)
	delete(bad, "helper_started.json")
	if inv.compareUpgradeReport([]byte(raw), f.a.ID, head, auth, records) == nil ||
		inv.compareUpgradeReport([]byte(raw), node, hash(nil), auth, records) == nil ||
		inv.compareUpgradeReport([]byte(raw), node, head, append(auth, ' '), records) == nil ||
		inv.compareUpgradeReport([]byte(raw), node, head, auth, bad) == nil {
		t.Fatal("accepted unrelated evidence")
	}
}

func (inv upgradeInventory) compareUpgradeReport(raw []byte, reporter, head string, envelope []byte, records map[string]string) error {
	r, err := parseUpgradeReport(raw)
	if err != nil || reporter != inv.NodeID || !upgradeID.MatchString(reporter) {
		return ErrRecoveryRequired
	}
	a, err := inv.verifyRecords(records)
	if err != nil {
		return ErrRecoveryRequired
	}
	return r.compare(a, head, envelope, records)
}
