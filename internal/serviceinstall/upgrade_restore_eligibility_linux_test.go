package serviceinstall

import (
	"context"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Eligibility is checked while the installer can still refuse publication.
// Neither a fresh intent nor a clear selector can repair a bad source pin.
func TestModernRollbackEligibility(t *testing.T) {
	c := newLockedCatalogFixture(t, "initial")
	_, tail := interruptedUpgradeFixture(t, c.f, 6)
	history, err := c.s.verifySnapshotHistory(t.Context(), *c.head, upgradeJournalScanner(c.j.data))
	journalOK(t, err)
	var original upgradeJournalPlan
	if !canonicalUpgradeRecord(tail.Records["plan.json"], &original) {
		t.Fatal("plan")
	}
	for _, fault := range []string{
		"ready", "max_rows", "no_restart", "missing_head", "too_many_rows", "used_all", "bad_digest",
		"missing_source", "wrong_agent", "wrong_manifest", "target_source", "legacy", "no_compat", "writes_state", "floor", "plan_version", "generation",
		"no_intent", "early", "expired", "signature", "no_reader", "selector", "unreadable", "late_selector", "late_error",
		"legacy_empty", "legacy_source", "legacy_issuer", "legacy_restart",
	} {
		t.Run(fault, func(t *testing.T) {
			pins, proof, plan := history.pins, tail.Proof, original
			compat := *proof.Compat
			proof.Compat = &compat
			m := installedModernRollback{
				source: modernNodeSource{pins.manifestSHA256, proof.Installed.Agent.SHA256},
				issuer: upgradeIssuerHead{len(c.rows), hash([]byte(c.rows[len(c.rows)-1]))},
				prepare: func(context.Context, upgradegrant.RollbackHeartbeatRegistration) (modernRestartReview, error) {
					t.Fatal("pre-publication review attempted restart")
					return modernRestartReview{}, ErrRecoveryRequired
				},
			}
			reads := 0
			read := func() (*upgradegrant.RollbackSelector, error) {
				reads++
				if fault == "selector" || fault == "late_selector" && reads == 2 {
					return &upgradegrant.RollbackSelector{}, nil
				}
				if fault == "unreadable" || fault == "late_error" && reads == 2 {
					return nil, ErrRecoveryRequired
				}
				return nil, nil
			}
			switch fault {
			case "max_rows":
				m.issuer.Count = 1024
			case "no_restart":
				m.prepare = nil
			case "missing_head":
				m.issuer.Count = 0
			case "too_many_rows":
				m.issuer.Count = 1025
			case "used_all":
				proof.Consumed = upgradeConsumption{hash(nil): proof.NodeID}
			case "bad_digest":
				m.issuer.SHA256 = "invalid"
			case "missing_source":
				m.source = modernNodeSource{}
			case "wrong_agent":
				m.source.agent = hash(nil)
			case "wrong_manifest":
				m.source.manifest = hash(nil)
			case "target_source":
				pins.manifestSHA256 = plan.Binding.ManifestSHA256
				m.source.manifest = pins.manifestSHA256
			case "legacy":
				pins.sourceWithoutCompat = true
			case "no_compat":
				proof.Compat = nil
			case "writes_state":
				proof.Compat.Record.HelperStartWritesState = true
			case "floor":
				proof.Compat.Record.NodeRollbackFloor = proof.Manifest.Version
			case "plan_version":
				plan.Version++
			case "generation":
				proof.Generation.HelperSHA256 = hash(nil)
			case "no_intent":
				proof.IntentTime = time.Time{}
			case "early":
				proof.IntentTime = plan.Authorization.Payload.IssuedAt.Add(-time.Second)
			case "expired":
				proof.IntentTime = plan.Authorization.Payload.ExpiresAt.Add(time.Second)
			case "signature":
				plan.Authorization.Signature = ""
			case "no_reader":
				read = nil
			case "legacy_empty", "legacy_source", "legacy_issuer", "legacy_restart":
				pins.sourceWithoutCompat = true
				if fault != "legacy_source" {
					m.source = modernNodeSource{}
				}
				if fault != "legacy_issuer" {
					m.issuer = upgradeIssuerHead{}
				}
				if fault != "legacy_restart" {
					m.prepare = nil
				}
			}
			eligible := m.eligible(pins, proof.upgradePlanEvidence, plan)
			ready := m.ready(pins, proof, plan, read)
			switch fault {
			case "ready", "max_rows":
				if !eligible || !ready || reads != 1 {
					t.Fatal("valid restart refused", eligible, ready, reads)
				}
			case "no_intent", "early", "expired", "signature", "no_reader", "selector", "unreadable":
				if !eligible || ready {
					t.Fatal("intent or selector bypass", eligible, ready)
				}
			case "late_selector", "late_error":
				if !eligible || !ready || reads != 1 || m.ready(pins, proof, plan, read) || reads != 2 {
					t.Fatal("stale selector clearance")
				}
			case "legacy_empty":
				if eligible || !ready || reads != 0 {
					t.Fatal("legacy handoff changed", eligible, ready, reads)
				}
			default:
				if eligible || ready {
					t.Fatal("accepted ineligible restart", eligible, ready)
				}
			}
		})
	}
}
