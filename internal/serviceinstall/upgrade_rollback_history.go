package serviceinstall

import (
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Project only the fields shared by both canonical formats. The inventory
// head must always cover the original bytes, including rollback evidence.
func decodeSettledReceipt(raw string) (upgradeJournalReceipt, *upgradegrant.RollbackReceipt, bool) {
	var receipt upgradeJournalReceipt
	if canonicalUpgradeRecord(raw, &receipt) {
		return receipt, nil, true
	}
	var rollback upgradegrant.RollbackReceipt
	if len(raw) > 16<<10 || !canonicalUpgradeRecord(raw, &rollback) || !rollback.Valid() {
		return upgradeJournalReceipt{}, nil, false
	}
	return upgradeJournalReceipt{Binding: rollback.Binding, Stages: rollback.Stages, LastStageSHA256: rollback.LastStageSHA256, Outcome: rollback.Outcome}, &rollback, true
}

// Only the signed snapshot reader and its independent responder have the
// installation and publisher evidence needed to accept a full rollback.
func (pins *upgradeHistoryPins) advanceHistory(proof upgradeHistoricalProof, a upgradeReplayAttempt, initial upgradeInitialInstall, targetManifest string, source legacyNodeSource, r *upgradegrant.RollbackReceipt, rawPlan string) bool {
	return pins.advancePinnedHistory(proof, a, initial, targetManifest, source, modernNodeSource{}, r, rawPlan)
}

func (pins *upgradeHistoryPins) advancePinnedHistory(proof upgradeHistoricalProof, a upgradeReplayAttempt, initial upgradeInitialInstall, targetManifest string, legacy legacyNodeSource, modern modernNodeSource, r *upgradegrant.RollbackReceipt, rawPlan string) bool {
	next := *pins
	if !next.advance(proof, a, initial, targetManifest) {
		return false
	}
	if r != nil {
		var plan upgradeJournalPlan
		if !canonicalUpgradeRecord(rawPlan, &plan) ||
			proof.IntentTime.Before(plan.Authorization.Payload.IssuedAt) || !pins.matchesRollback(proof, plan.Binding, r) {
			return false
		}
		// Choose the protocol from the authenticated source history. The
		// independent signer checks the corresponding heartbeat evidence.
		if pins.sourceWithoutCompat {
			if !legacy.matches(*pins, initial, proof, plan) {
				return false
			}
		} else if !modern.matches(*pins, proof, plan) || !r.VerifiedAt.Before(proof.CertificateExpires) {
			return false
		}
		next.lastObservationFloor = r.VerifiedAt
		next.restoredGeneration = r.Evidence.ToGenerationSHA256
	} else if pins.restoredGeneration != "" {
		// A compact successor cannot establish what ran after the restart.
		if a.Completion == nil {
			return false
		}
		next.restoredGeneration = ""
	}
	*pins = next
	return true
}

func (pins upgradeHistoryPins) matchesRollback(proof upgradeHistoricalProof, b upgradePlanBinding, r *upgradegrant.RollbackReceipt) bool {
	if r == nil || !r.Valid() {
		return false
	}
	c := r.Evidence
	if r.VerifiedAt.After(time.Now().UTC()) || !c.StageTimes[0].Equal(proof.IntentTime) ||
		c.FromManifestSHA256 != pins.manifestSHA256 || c.ToManifestSHA256 != b.ManifestSHA256 ||
		c.FromGenerationSHA256 != b.GenerationSHA256 || c.Files[0].SHA256 != pins.installedPreflightSHA256 {
		return false
	}
	g := proof.Generation
	if g.CgroupInode == r.RestoredCgroupInode {
		return false
	}
	g.CgroupInode = r.RestoredCgroupInode
	if !g.ValidQualificationGeneration() || g.SHA256() != c.ToGenerationSHA256 {
		return false
	}
	// The candidate remains staged. All service files must describe the
	// source installation, including its optional forwarding unit.
	units := installationUnits(proof.Installed)
	if len(c.Files) != len(units)+2 || c.Files[len(c.Files)-1].SHA256 != b.TargetAgentSHA256 {
		return false
	}
	slices.Sort(units)
	for i, unit := range units {
		path := unitPath(unit)
		body, ok := InstalledFileBytes(proof.Installed, path)
		file := c.Files[i+1]
		if !ok || file.Path != path || file.SHA256 != hash(body) {
			return false
		}
	}
	return true
}
