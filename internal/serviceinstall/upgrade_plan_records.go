package serviceinstall

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Private offline format. A separate inventory witness authenticates the
// installation and terminal receipt. Its signature alone cannot establish
// freshness. Pin the latest envelope outside DATA, even for an empty history.
const upgradeSnapshotDomain = "linux_node_service_upgrade_snapshot/v1\x00"

type upgradeSnapshot struct {
	Version                                               int
	NodeID                                                string
	InstallIntentSHA256, InstallReceiptSHA256, HeadSHA256 string
}

type signedUpgradeSnapshot struct {
	Snapshot  upgradeSnapshot
	Signature string
}

type upgradeInventory struct {
	NodeID, LatestSHA256 string
	Witness              ed25519.PublicKey
	// Indexed by source receipt. Supply independently verified observations
	// at intent, including historical trust and paired release outputs.
	History map[string]upgradeHistoricalProof
}

type upgradeHistoricalProof struct {
	upgradePlanEvidence
	IntentTime time.Time
}

func (inv upgradeInventory) authenticate(raw []byte) (upgradeSnapshot, error) {
	var zero upgradeSnapshot
	var envelope signedUpgradeSnapshot
	if len(inv.Witness) != ed25519.PublicKeySize || !upgradeID.MatchString(inv.NodeID) ||
		len(raw) > maxJSON || hash(raw) != inv.LatestSHA256 || !canonicalUpgradeRecord(string(raw), &envelope) {
		return zero, ErrRecoveryRequired
	}
	s := envelope.Snapshot
	body, err := json.Marshal(s)
	sig, sigErr := base64.RawURLEncoding.DecodeString(envelope.Signature)
	if err != nil || sigErr != nil || base64.RawURLEncoding.EncodeToString(sig) != envelope.Signature ||
		s.Version != 1 || s.NodeID != inv.NodeID || !validHash(s.InstallIntentSHA256) ||
		!validHash(s.InstallReceiptSHA256) || !validHash(s.HeadSHA256) ||
		!ed25519.Verify(inv.Witness, append([]byte(upgradeSnapshotDomain), body...), sig) {
		return zero, ErrRecoveryRequired
	}
	return s, nil
}

type upgradeJournalPlan struct {
	Version       int
	Binding       upgradePlanBinding
	Authorization upgradeAuthorization
}

type upgradeJournalStage struct {
	Stage          string
	Binding        upgradeReplayBinding
	PreviousSHA256 string
}

type upgradeJournalReceipt = upgradegrant.JournalReceipt

func canonicalUpgradeRecord(raw string, dst any) bool {
	if len(raw) == 0 || len(raw) > maxJSON || decode([]byte(raw), dst) != nil {
		return false
	}
	b, err := json.Marshal(dst)
	return err == nil && bytes.Equal(b, []byte(raw))
}

// Verify links back from the receipt to the plan. Authentication is complete
// only after readUpgradeJournal checks the whole chain against the signed head.
func (inv upgradeInventory) verifyRecords(records map[string]string) (upgradeReplayAttempt, error) {
	var receipt upgradeJournalReceipt
	if !canonicalUpgradeRecord(records["receipt.json"], &receipt) {
		return upgradeReplayAttempt{}, ErrRecoveryRequired
	}
	return inv.verifyLinkedRecords(records, receipt)
}

func (inv upgradeInventory) verifyLinkedRecords(records map[string]string, receipt upgradeJournalReceipt) (upgradeReplayAttempt, error) {
	var zero upgradeReplayAttempt
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(records["plan.json"], &plan) || plan.Version != 1 ||
		len(records) != len(receipt.Stages)+2 {
		return zero, ErrRecoveryRequired
	}
	_, reopened := records["admission_reopen_intent.json"]
	a := upgradeReplayAttempt{Receipt: receipt.Binding, Outcome: receipt.Outcome, Stages: receipt.Stages, ReopenAbsent: !reopened}
	if !a.settled() {
		return zero, ErrRecoveryRequired
	}
	b := plan.Binding
	proof, ok := inv.History[b.FromReceiptSHA256]
	auth, err := json.Marshal(plan.Authorization)
	if !ok || proof.NodeID != inv.NodeID || err != nil ||
		validateUpgradePlanAuthority(b, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil {
		return zero, ErrRecoveryRequired
	}
	// The ID is covered by the verified CP signature. A journal stage
	// cannot independently select a different grant identity.
	a.AuthorizationID = plan.Authorization.Payload.ID
	prev := hash([]byte(records["plan.json"]))
	a.ReviewedPlan = upgradeReplayBinding{FromReceiptSHA256: b.FromReceiptSHA256, PlanSHA256: prev, AuthorizationSHA256: b.AuthorizationSHA256}
	for _, name := range receipt.Stages {
		raw := records[name+".json"]
		var stage upgradeJournalStage
		if !canonicalUpgradeRecord(raw, &stage) || stage.Stage != name ||
			stage.Binding != a.ReviewedPlan || stage.PreviousSHA256 != prev {
			return zero, ErrRecoveryRequired
		}
		if name == "intent" {
			a.Intent = stage.Binding
		}
		prev = hash([]byte(raw))
	}
	if a.Receipt != a.ReviewedPlan || receipt.LastStageSHA256 != prev {
		return zero, ErrRecoveryRequired
	}
	if receipt.Completion != nil {
		// First settlement requires intent at or after issuance even when
		// the historical authorization check tolerates clock skew.
		if proof.IntentTime.Before(plan.Authorization.Payload.IssuedAt) ||
			!receipt.ValidCompletion() || !proof.matchesCompletion(b, receipt.Completion) {
			return zero, ErrRecoveryRequired
		}
		a.Completion = receipt.Completion
	}
	return a, nil
}

// The signed grant and historical observation establish the source
// generation, target release and exact replacements derived from the plan.
// Source release and installed preflight bytes require chain continuity.
// Only a separate observation can establish the replacement helper's
// generation and the actual file identities.
func (proof upgradeHistoricalProof) matchesCompletion(b upgradePlanBinding, c *upgradegrant.Completion) bool {
	if !c.StageTimes[0].Equal(proof.IntentTime) || c.FromGenerationSHA256 != b.GenerationSHA256 ||
		c.ToManifestSHA256 != b.ManifestSHA256 {
		return false
	}
	target, ok := upgradedPlan(proof.Installed, proof.Manifest)
	if !ok {
		return false
	}
	agent := c.Files[len(c.Files)-1]
	units := installationUnits(target)
	if agent.Path != installedAgentPath(target) || agent.SHA256 != b.TargetAgentSHA256 ||
		len(c.Files) != len(units)+2 {
		return false
	}
	slices.Sort(units)
	for i, unit := range units {
		path := unitPath(unit)
		raw, ok := InstalledFileBytes(target, path)
		file := c.Files[i+1]
		if !ok || file.Path != path || file.SHA256 != hash(raw) {
			return false
		}
	}
	return true
}
