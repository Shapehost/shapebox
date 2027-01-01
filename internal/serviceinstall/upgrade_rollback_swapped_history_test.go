package serviceinstall

import (
	"crypto/ed25519"
	"maps"
	"slices"
	"testing"
	"time"
)

func TestUpgradeSwappedRollbackHistory(t *testing.T) {
	f, catalog := archivedUpgradeFixture(t)
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := upgradeCurrentSource{Initial: f.initial, NodeID: f.e.NodeID, Releases: catalog, Witness: pub}
	snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, f.b.FromReceiptSHA256}
	pins, err := s.initialPins(t.Context(), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	target, ok := upgradedPlan(f.e.Installed, f.e.Manifest)
	if !ok {
		t.Fatal("invalid target")
	}
	from, _, ok := upgradedPreflights(f.e.Installed, target, f.initial)
	if !ok {
		t.Fatal("missing source preflight")
	}
	for _, fault := range []string{"none", "wrong-digest", "noncanonical", "compact", "oversize", "reopen", "pending", "unknown", "prior", "consumption", "partial",
		"wrong-source", "missing", "extra", "altered", "binding", "last", "generation", "inode", "file", "intent-time", "expired",
		"floor", "target-floor", "writes-state", "authority", "staged", "failure", "before-swap", "after-start"} {
		t.Run(fault, func(t *testing.T) {
			n := 7
			if fault == "before-swap" {
				n = 6
			} else if fault == "after-start" {
				n = 8
			}
			attempt := *f
			if fault == "authority" {
				attempt.domain = "wrong domain"
			}
			// Sign the unsafe declaration too. A signature mismatch would
			// otherwise mask a missing rollback-floor or state-write check.
			if fault == "writes-state" || fault == "target-floor" {
				c := *f.e.Compat
				c.Record.HelperStartWritesState = fault == "writes-state"
				if fault == "target-floor" {
					c.Record.NodeRollbackFloor = f.e.Manifest.Version
				}
				attempt.e.Compat = &c
				attempt.e.Manifest.Files = slices.Clone(f.e.Manifest.Files)
				archiveUpgrade(t, &attempt, "new")
				prior, prefix := interruptedUpgradeFixture(t, &attempt, 7)
				if got, err := classifyUpgradeInterruption(prior, prefix); err != nil || got != upgradeRetainStateRisk {
					t.Fatal("expected a signed but unsafe swap", err)
				}
			}
			records, r := fullRollbackRecords(t, &attempt, n, target, from)
			compact := records["receipt.json"]
			source := modernNodeSource{f.initial.ManifestSHA256, f.e.Installed.Agent.SHA256}
			prior := upgradeReplayHistory{f.b.FromReceiptSHA256, []upgradeReplayAttempt{}, true}
			tail := upgradeInterruptedTail{NodeID: f.e.NodeID, Reviewed: r.Binding.PlanSHA256, Directory: "0001-" + r.Binding.PlanSHA256,
				Proof: upgradeHistoricalProof{attempt.e, f.now}, Records: records, Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}
			local := pins
			other := hash([]byte("other"))
			switch fault {
			case "reopen":
				tail.Reopen = upgradeMarkerPresent
			case "pending":
				tail.Pending = upgradeMarkerPresent
			case "unknown":
				tail.Pending = 0
			case "prior":
				prior.PendingResolved = false
			case "consumption":
				tail.Proof.Consumed = nil
			case "partial":
				tail.Exhaustive = false
			case "wrong-source":
				source.agent = other
			case "missing":
				delete(records, "swapped.json")
			case "extra":
				records["helper_started.json"] = ""
			case "altered":
				records["swap_intent.json"] = records["staged.json"]
			case "binding":
				r.Binding.PlanSHA256 = other
			case "last":
				r.LastStageSHA256 = other
			case "generation":
				r.Evidence.ToGenerationSHA256 = other
			case "inode":
				r.RestoredCgroupInode++
			case "file":
				r.Evidence.Files[1].SHA256 = other
			case "intent-time":
				r.Evidence.StageTimes[0] = f.now.Add(time.Millisecond)
			case "expired":
				r.VerifiedAt = f.e.CertificateExpires
			case "floor":
				local.dataFloor = f.e.Manifest.Version
			case "staged":
				local.retainedAgents = []string{source.agent, target.Agent.SHA256}
			case "failure":
				r.Outcome = "rollback_failed"
			}
			raw := string(upgradeJSON(t, r))
			switch fault {
			case "noncanonical":
				raw += "\n"
			case "compact":
				raw = compact
			case "oversize":
				raw += string(make([]byte, 16<<10))
			}
			records["receipt.json"] = raw
			// Re-pin each mutation so the outer digest cannot mask a bad link.
			expected := hash([]byte(raw))
			if fault == "wrong-digest" {
				expected = other
			}
			before := maps.Clone(records)
			if local.matchesSwappedHistory(prior, tail, f.initial, source, expected) != (fault == "none") || !maps.Equal(records, before) {
				t.Fatal("wrong historical result or changed journal")
			}
			if fault == "none" {
				if _, _, settled := decodeSettledReceipt(raw); settled || r.Valid() || pins.matchesRollback(tail.Proof, attempt.b, &r) {
					t.Fatal("archive-only evidence entered live rollback or settlement")
				}
			}
		})
	}
}
