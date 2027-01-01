//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package machines

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01CrashRollbackPacket(t *testing.T) {
	const manifest = "edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092"
	const helper = "1b726f8e7cb01f400ca61eaedb0ec66f90d940317d3f4bbb1e58bfc38ecf0ce9"
	hash := func(s string) string { return upgradeHistoryHash([]byte(s)) }
	binding := upgradegrant.ReplayBinding{
		FromReceiptSHA256: hash("installation"), PlanSHA256: hash("plan"), AuthorizationSHA256: hash("grant"),
	}
	wire, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	previous := binding.PlanSHA256
	record := func(stage string) string {
		return `{"Stage":"` + stage + `","Binding":` + string(wire) + `,"PreviousSHA256":"` + previous + `"}`
	}
	var swapped string
	for _, name := range upgradegrant.CompletedStages() {
		previous = hash(record(name))
		intent := record("rollback_intent")
		ordinary := name == "swap_intent" || name == "helper_started"
		if matchesRollbackIntent(binding, intent, manifest, helper) != (ordinary || name == "swapped") ||
			matchesRollbackIntent(binding, intent, hash("other"), helper) != ordinary ||
			matchesRollbackIntent(binding, intent, manifest, hash("other")) != ordinary {
			t.Fatalf("unexpected rollback eligibility after %s", name)
		}
		if name == "swapped" {
			swapped = intent
		}
	}
	now := time.Now().UTC()
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	head := UpgradeIssuerHead{InstallSHA256: binding.FromReceiptSHA256, HeadSHA256: hash("issuer"),
		Sequence: 1, CanonicalBytes: 123, PublicKey: key, KeyID: executiongrant.KeyIDFor(key)}
	r := upgradegrant.RollbackHeartbeatRegistration{
		Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Sequence: 2, Expires: now.Add(time.Hour).Truncate(time.Second),
		Generation: hash("restored"), SourceGeneration: hash("source"), Binding: binding, IssuerHeadSHA256: head.HeadSHA256,
		Intent: now.Add(-time.Minute), RollbackIntent: now, RollbackIntentSHA256: hash(swapped),
	}
	b := UpgradeRollbackEvidence{Registration: r, IntentRecord: swapped, TargetManifest: manifest, TargetHelper: helper,
		Prior: UpgradePriorJournal{NodeID: r.Node, InstallSHA256: head.InstallSHA256, HeadSHA256: head.InstallSHA256,
			PendingResolved: true, Attempts: []UpgradePriorAttempt{}}}
	o := UpgradeObservation{Actor: strings.Repeat("b", 32), LoginEvent: strings.Repeat("c", 32), ObserveUntil: now.Add(time.Minute),
		Evidence: UpgradeHeartbeatEvidence{Head: head, ReviewUntil: now.Add(20 * time.Second), Rollback: &b}}
	raw, err := o.MarshalPacket()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseUpgradeObservation(raw)
	if err != nil || parsed.Evidence.Rollback == nil || parsed.Evidence.Rollback.Registration != r || parsed.Evidence.Rollback.IntentRecord != swapped {
		t.Fatal("changed crash observation", err)
	}
	for _, bad := range []string{swapped + "\n", strings.Replace(swapped, binding.PlanSHA256, hash("other"), 1), record("rollback_intent")} {
		b.IntentRecord, b.Registration.RollbackIntentSHA256 = bad, hash(bad)
		if _, err := o.MarshalPacket(); err == nil {
			t.Fatal("accepted altered rollback record with recomputed digest")
		}
	}
}
