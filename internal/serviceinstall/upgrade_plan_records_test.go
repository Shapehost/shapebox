package serviceinstall

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func upgradeRecords(t *testing.T, f *upgradeFixture, attempt upgradeReplayAttempt) map[string]string {
	t.Helper()
	var auth upgradeAuthorization
	if err := json.Unmarshal(f.sign(t), &auth); err != nil {
		t.Fatal(err)
	}
	plan := upgradeJSON(t, upgradeJournalPlan{1, f.b, auth})
	records := map[string]string{"plan.json": string(plan)}
	prev := hash(plan)
	b := upgradeReplayBinding{FromReceiptSHA256: f.b.FromReceiptSHA256, PlanSHA256: prev, AuthorizationSHA256: f.b.AuthorizationSHA256}
	for _, name := range attempt.Stages {
		raw := upgradeJSON(t, upgradeJournalStage{name, b, prev})
		records[name+".json"] = string(raw)
		prev = hash(raw)
	}
	records["receipt.json"] = string(upgradeJSON(t, upgradeJournalReceipt{Binding: b, Stages: attempt.Stages, LastStageSHA256: prev, Outcome: attempt.Outcome}))
	return records
}

func signUpgradeSnapshot(t *testing.T, key ed25519.PrivateKey, s upgradeSnapshot) []byte {
	t.Helper()
	sig := ed25519.Sign(key, append([]byte("linux_node_service_upgrade_snapshot/v1\x00"), upgradeJSON(t, s)...))
	return upgradeJSON(t, signedUpgradeSnapshot{s, base64.RawURLEncoding.EncodeToString(sig)})
}

func TestUpgradePlanIndependentSnapshot(t *testing.T) {
	f := newUpgradeFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := upgradeSnapshot{1, f.a.NodeID, hash([]byte("intent")), hash([]byte("install")), hash([]byte("head"))}
	raw := signUpgradeSnapshot(t, key, s)
	inv := upgradeInventory{NodeID: s.NodeID, LatestSHA256: hash(raw), Witness: pub}
	if got, err := inv.authenticate(raw); err != nil || got != s {
		t.Fatalf("snapshot returned %v, %v", got, err)
	}
	s.HeadSHA256 = s.InstallReceiptSHA256
	if _, err := inv.authenticate(signUpgradeSnapshot(t, key, s)); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("accepted stale signed head")
	}
	wrongSigner := signUpgradeSnapshot(t, f.key, s)
	s.NodeID = f.a.ID
	for _, bad := range [][]byte{signUpgradeSnapshot(t, key, s), wrongSigner, append(raw, '\n'), raw[:len(raw)-1]} {
		inv.LatestSHA256 = hash(bad)
		if _, err := inv.authenticate(bad); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("accepted invalid snapshot")
		}
	}
}

func TestUpgradePlanCanonicalRecords(t *testing.T) {
	f := newUpgradeFixture(t)
	parent := f.b.FromReceiptSHA256
	inv := upgradeInventory{NodeID: f.a.NodeID, History: map[string]upgradeHistoricalProof{parent: {f.e, f.now}}}
	refuse := func(records map[string]string) {
		t.Helper()
		if _, err := inv.verifyRecords(records); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("accepted invalid records")
		}
	}
	for _, attempt := range upgradeReplayFixture().Attempts {
		records := upgradeRecords(t, f, attempt)
		a, err := inv.verifyRecords(records)
		if err != nil || a.Outcome != attempt.Outcome || a.Intent.AuthorizationSHA256 != f.b.AuthorizationSHA256 {
			t.Fatalf("unexpected projection %v, %v", a, err)
		}
		for name, raw := range records {
			bad := maps.Clone(records)
			delete(bad, name)
			refuse(bad)
			for _, altered := range []string{raw[:len(raw)-1], raw + "\n", `{"unknown":0,` + raw[1:], raw[:len(raw)-1] + "," + raw[1:]} {
				bad[name] = altered
				refuse(bad)
			}
		}
		bad := maps.Clone(records)
		bad["intent.json"], bad["staged.json"] = bad["staged.json"], bad["intent.json"]
		refuse(bad)
		var stage upgradeJournalStage
		if err := decode([]byte(records["staged.json"]), &stage); err != nil {
			t.Fatal(err)
		}
		stage.PreviousSHA256 = hash(nil)
		bad = maps.Clone(records)
		bad["staged.json"] = string(upgradeJSON(t, stage))
		refuse(bad)
	}
	attempt := upgradeReplayFixture().Attempts[1]
	for n := range attempt.Stages {
		short := attempt
		short.Stages = attempt.Stages[:n]
		refuse(upgradeRecords(t, f, short))
	}
	records := upgradeRecords(t, f, attempt)
	inv.History[parent] = upgradeHistoricalProof{f.e, f.a.ExpiresAt}
	refuse(records)
	delete(inv.History, parent)
	refuse(records)
	inv.History[parent] = upgradeHistoricalProof{f.e, f.now}
	f.a.UpgradeAllowed = false
	refuse(upgradeRecords(t, f, attempt))
}

// A retained rollback intent is part of the receipt chain. In particular,
// recomputing the last digest cannot repair a foreign authorization or a
// link that skips the last forward stage.
func TestUpgradePlanRetainedRollbackIntent(t *testing.T) {
	f := newUpgradeFixture(t)
	inv := upgradeInventory{NodeID: f.a.NodeID, History: map[string]upgradeHistoricalProof{f.b.FromReceiptSHA256: {f.e, f.now}}}
	forward := upgradeReplayFixture().Attempts[1].Stages
	for i, name := range forward {
		t.Run(name, func(t *testing.T) {
			stages := append([]string{}, forward[:i+1]...)
			attempt := upgradeReplayAttempt{Stages: append(stages, "rollback_intent"), Outcome: "rolled_back"}
			records := upgradeRecords(t, f, attempt)
			before := maps.Clone(records)
			a, err := inv.verifyRecords(records)
			if !maps.Equal(before, records) {
				t.Fatal("mutated journal")
			}
			if i < 5 || i > 8 {
				if err != ErrRecoveryRequired || a.AuthorizationID != "" {
					t.Fatal("accepted out-of-window intent", err)
				}
				return
			}
			if err != nil || a.AuthorizationID != f.a.ID || a.Outcome != "rolled_back" || !a.ReopenAbsent || !slices.Equal(a.Stages, attempt.Stages) {
				t.Fatal("lost rollback intent", err)
			}
		})
	}
	stages := append([]string{}, forward[:7]...)
	records := upgradeRecords(t, f, upgradeReplayAttempt{Stages: append(stages, "rollback_intent"), Outcome: "rolled_back"})
	const key = "rollback_intent.json"
	for _, fault := range []string{"omitted", "unlisted", "wrong predecessor", "foreign grant", "foreign parent", "foreign plan", "wrong name", "torn", "noncanonical", "detached receipt", "failed", "completed", "extra reopen", "extra failure", "repeated", "continued"} {
		t.Run(fault, func(t *testing.T) {
			bad := maps.Clone(records)
			var stage upgradeJournalStage
			var receipt upgradeJournalReceipt
			if !canonicalUpgradeRecord(bad[key], &stage) || !canonicalUpgradeRecord(bad["receipt.json"], &receipt) {
				t.Fatal("invalid fixture")
			}
			switch fault {
			case "wrong predecessor":
				stage.PreviousSHA256 = hash([]byte(bad["swap_intent.json"]))
			case "foreign grant":
				stage.Binding.AuthorizationSHA256 = hash([]byte("other"))
			case "foreign parent":
				stage.Binding.FromReceiptSHA256 = hash([]byte("other"))
			case "foreign plan":
				stage.Binding.PlanSHA256 = hash([]byte("other"))
			case "wrong name":
				stage.Stage = "rolled_back"
			}
			bad[key] = string(upgradeJSON(t, stage))
			switch fault {
			case "torn":
				bad[key] = ""
			case "noncanonical":
				bad[key] += "\n"
			case "failed":
				receipt.Outcome = "rollback_failed"
			case "completed":
				receipt.Outcome = "completed"
			case "extra reopen":
				bad["admission_reopen_intent.json"] = ""
			case "extra failure":
				bad["rollback_failed.json"] = "{}"
			}
			receipt.LastStageSHA256 = hash([]byte(bad[key]))
			switch fault {
			case "omitted":
				delete(bad, key)
			case "unlisted":
				receipt.Stages = stages
				receipt.LastStageSHA256 = hash([]byte(bad["swapped.json"]))
			case "detached receipt":
				receipt.LastStageSHA256 = hash([]byte(bad["swapped.json"]))
			}
			bad["receipt.json"] = string(upgradeJSON(t, receipt))
			if fault == "repeated" || fault == "continued" {
				next := "helper_started"
				if fault == "repeated" {
					next = "rollback_intent"
				}
				bad = upgradeRecords(t, f, upgradeReplayAttempt{Stages: append(receipt.Stages, next), Outcome: "rolled_back"})
			}
			if got, err := inv.verifyRecords(bad); err != ErrRecoveryRequired || got.AuthorizationID != "" || got.Stages != nil {
				t.Fatal("invalid journal produced a projection", err)
			}
		})
	}
}

func upgradeFullRecords(t *testing.T, f *upgradeFixture, fromManifest, preflight, toGeneration string) map[string]string {
	t.Helper()
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	var receipt upgradeJournalReceipt
	target, ok := upgradedPlan(f.e.Installed, f.e.Manifest)
	if !ok || !canonicalUpgradeRecord(records["receipt.json"], &receipt) {
		t.Fatal("invalid completed fixture")
	}
	c := &upgradegrant.Completion{
		Version: 1, Class: "ii", Ready: "not_claimed",
		FromManifestSHA256: fromManifest, ToManifestSHA256: f.b.ManifestSHA256,
		FromGenerationSHA256: f.b.GenerationSHA256, ToGenerationSHA256: toGeneration,
	}
	for i := range receipt.Stages {
		c.StageTimes = append(c.StageTimes, f.now.UTC().Add(time.Duration(i)*time.Second))
	}
	add := func(path, digest string, mode uint32) {
		c.Files = append(c.Files, upgradegrant.ReceiptFile{Path: path, SHA256: digest, Mode: mode, Device: 1, Inode: uint64(100 + len(c.Files))})
	}
	add(configRoot+"/preflight.json", preflight, 0600)
	add(unitPath(helperUnitName), hash([]byte(target.HelperUnit)), 0644)
	if target.Forwarding != nil {
		add(unitPath(networkUnitName), hash([]byte(target.Forwarding.Unit)), 0644)
	}
	add(unitPath(nodeUnitName), hash([]byte(target.NodeUnit)), 0644)
	add(installedAgentPath(target), target.Agent.SHA256, 0555)
	receipt.Completion = c
	if !receipt.ValidCompletion() {
		t.Fatal("invalid full fixture")
	}
	records["receipt.json"] = string(upgradeJSON(t, receipt))
	return records
}

func TestUpgradePlanCompletionBindings(t *testing.T) {
	for _, forwarding := range []bool{false, true} {
		f := newUpgradeFixture(t)
		if forwarding {
			p := f.e.Installed
			p.Config.ManagedIPv4Forwarding = true
			p.Forwarding = &ForwardingPlan{Before: forwardingFixture()}
			f.e.Installed = SealPlan(p)
			f.b.FromPlanSHA256 = f.e.Installed.Digest
		}
		inv := upgradeInventory{NodeID: f.a.NodeID, History: map[string]upgradeHistoricalProof{f.b.FromReceiptSHA256: {f.e, f.now}}}
		records := upgradeFullRecords(t, f, hash([]byte("previous manifest")), hash([]byte("preflight")), hash([]byte("new generation")))
		a, err := inv.verifyRecords(records)
		if err != nil || a.Completion == nil || a.AuthorizationID != f.a.ID {
			t.Fatal("lost valid completion", forwarding, err)
		}
		compact := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
		if got, err := inv.verifyRecords(compact); err != nil || got.Completion != nil {
			t.Fatal("compact replay changed", err)
		}
		early := *f
		early.a.IssuedAt = f.now.Add(time.Second)
		if _, err := inv.verifyRecords(upgradeRecords(t, &early, upgradeReplayFixture().Attempts[1])); err != nil {
			t.Fatal("legacy clock skew", err)
		}
		if _, err := inv.verifyRecords(upgradeFullRecords(t, &early, hash([]byte("previous manifest")), hash([]byte("preflight")), hash([]byte("new generation")))); err != ErrRecoveryRequired {
			t.Fatal("full intent precedes issuance", err)
		}
		for _, fault := range []string{"intent", "source generation", "target manifest", "wrong executable", "helper", "node", "forwarding", "missing time", "rollback"} {
			t.Run(fault, func(t *testing.T) {
				bad := maps.Clone(records)
				var receipt upgradeJournalReceipt
				if !canonicalUpgradeRecord(bad["receipt.json"], &receipt) {
					t.Fatal("invalid full receipt")
				}
				c := receipt.Completion
				other := hash([]byte("substitution"))
				switch fault {
				case "intent":
					c.StageTimes[0] = c.StageTimes[0].Add(time.Millisecond)
				case "source generation":
					c.FromGenerationSHA256 = other
				case "target manifest":
					c.ToManifestSHA256 = other
				case "wrong executable":
					last := &c.Files[len(c.Files)-1]
					last.SHA256, last.Path = other, releaseRoot+"/releases/"+other+"/node-agent"
				case "helper":
					c.Files[1].SHA256 = other
				case "node":
					c.Files[len(c.Files)-2].SHA256 = other
				case "forwarding":
					if forwarding {
						c.Files = slices.Delete(c.Files, 2, 3)
					} else {
						c.Files = slices.Insert(c.Files, 2, upgradegrant.ReceiptFile{Path: unitPath(networkUnitName), SHA256: other, Mode: 0644, Device: 1, Inode: 500})
					}
				case "missing time":
					c.StageTimes = nil
				case "rollback":
					bad = upgradeRecords(t, f, upgradeReplayFixture().Attempts[0])
					receipt = upgradeJournalReceipt{}
					if !canonicalUpgradeRecord(bad["receipt.json"], &receipt) {
						t.Fatal("invalid rollback fixture")
					}
					receipt.Completion = c
				}
				if fault != "missing time" && fault != "rollback" && !receipt.ValidCompletion() {
					t.Fatal("substitution should pass shape checks")
				}
				bad["receipt.json"] = string(upgradeJSON(t, receipt))
				if got, err := inv.verifyRecords(bad); err != ErrRecoveryRequired || got.Completion != nil || got.AuthorizationID != "" || got.Stages != nil {
					t.Fatal("replayed conflicting completion", err)
				}
			})
		}
	}
}
