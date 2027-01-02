package serviceinstall

import (
	"encoding/json"
	"maps"
	"reflect"
	"time"
)

func (c rebootCheckpoint) healthPins(p upgradeHistoricalProof, schema string) rebootHealthPins {
	return rebootHealthPins{Node: p.NodeID, Schema: schema, InstallSHA256: p.HeadReceiptSHA256,
		IssuerHeadSHA256: hash([]byte(c.Issuer)), SourceGeneration: p.Generation.SHA256(), HelperSHA256: p.Installed.Agent.SHA256,
		Certificate: c.Certificate, CertificateExpires: p.CertificateExpires}
}

// The caller authenticates the checkpoint, holds the installation locks and
// checks the empty publication area separately. Replay the original grant at
// intent only. It cannot authorize another launch on this boot.
func (c rebootCheckpoint) swappedJournal(j *upgradeJournalSnapshot, p upgradeHistoricalProof) (upgradeJournalPlan, bool) {
	var zero, plan upgradeJournalPlan
	// scanUpgradeRecords pins three directories, two install records,
	// the signed plan and the seven completed stages.
	const stampCount = 3 + 2 + 1 + 7
	if j == nil || c.Version != 1 || !c.Stop.valid() || c.Stop.Signal != 9 || len(j.install) != 2 ||
		p.Installed.Config.Installer.EnableService || p.Host.DataDir != p.Installed.Config.Installer.DataDir ||
		p.IntentTime != c.Times[0] || !c.Baseline.within(p.CertificateExpires) || c.Baseline.CapturedAt.Before(c.Times[6]) ||
		len(c.Stamps) != stampCount || !maps.Equal(c.Stamps, j.stamps) {
		return zero, false
	}
	for i, at := range c.Times {
		if at.IsZero() || at.Location() != time.UTC || i > 0 && at.Before(c.Times[i-1]) {
			return zero, false
		}
	}
	dir := "0001-" + c.Stop.Plan
	raw := j.records[dir]["plan.json"]
	if hash([]byte(raw)) != c.Stop.Plan || !canonicalUpgradeRecord(raw, &plan) ||
		!swappedRecoveryPrefix(j, p, c.Stop.Plan, raw, c.Stop.LastStage) || activeRollbackPredecessor(p, 7) != "swapped" ||
		!rebootSourceAuthority(p, plan) {
		return zero, false
	}
	b, grant := plan.Binding, plan.Authorization.Payload
	if b.AuthorizationSHA256 != c.Stop.Authorization || b.GenerationSHA256 != c.Stop.Generation ||
		grant.PreviousRelease != p.InstalledRelease || grant.CPRelease != p.Manifest.Version || p.IntentTime.Before(grant.IssuedAt) ||
		!c.swappedInstall(j.install, p, b) {
		return zero, false
	}
	genesis := initialUpgradeIssuerHead(p.NodeID, p.HeadReceiptSHA256)
	head := upgradeIssuerHead{1, hash([]byte(c.Issuer))}
	used := upgradeConsumption{b.AuthorizationSHA256: grant.ID}
	if verifyUpgradeIssuerHistory(p.NodeID, p.HeadReceiptSHA256, p.RuntimeTrust, genesis, head, []string{c.Issuer}, used) != nil {
		return zero, false
	}
	return plan, true
}

// The original completion binds the unchanged agent and its state directory.
// The swap replaced the units and installed preflight. Compare their original
// digests and both sets of lengths here. The locked file reader checks the
// actual backup and candidate bytes and their exact stamps before restoring.
func (c rebootCheckpoint) swappedInstall(install map[string]string, proof upgradeHistoricalProof, b upgradePlanBinding) bool {
	p := proof.Installed
	raw := install["complete.json"]
	plan, err := PlanFileBytes(p)
	if err != nil || string(plan) != c.InitialPlan || len(raw) > maxJSON || hash([]byte(raw)) != proof.HeadReceiptSHA256 ||
		DecodeInstallIntent(p, []byte(install["intent.json"])) != nil {
		return false
	}
	done, err := DecodeInstallCompletion(p, []byte(raw))
	if err != nil || !reflect.DeepEqual(done.ResumeRetirementPolicy, p.Config.ResumeRetirementPolicy) ||
		!ticketRecordsCoherent("", done.Files, done.State, done.MountTarget) ||
		done.State.Device == 0 || done.MountTarget.Device == 0 || done.State.SHA256 != "" || done.MountTarget.SHA256 != "" ||
		done.State.Device != c.Agent.Dev || done.State.Inode != c.Agent.Ino {
		return false
	}
	canonical, err := json.Marshal(done)
	if err != nil || string(canonical) != raw {
		return false
	}
	target, ok := upgradedPlan(p, proof.Manifest)
	if !ok {
		return false
	}
	initial := upgradeInitialInstall{Plan: c.InitialPlan, HelperPreflight: c.Preflight}
	from, to, ok := upgradedPreflights(p, target, initial)
	if !ok || !matchesSourcePolicy(proof.upgradePlanEvidence, from) {
		return false
	}
	source := c.Files.Source[1]
	for _, file := range done.Files {
		if file.Device == 0 || file.Path == installedAgentPath(p) && (file.Device != source.Dev || file.Inode != source.Ino) ||
			file.Path == configRoot+"/preflight.json" && file.SHA256 != hash(from) ||
			file.Path == configRoot+"/smoke-profile.json" && (p.SmokeProfile == nil || file.SHA256 != p.SmokeProfile.SHA256) {
			return false
		}
		if body, generated := InstalledFileBytes(p, file.Path); generated && hash(body) != file.SHA256 {
			return false
		}
	}
	seen := make(map[[2]uint64]bool)
	check := func(st upgradeJournalStamp, size int64) bool {
		id := [2]uint64{st.Dev, st.Ino}
		if st.Dev == 0 || st.Ino == 0 || size <= 0 || st.Size != size || seen[id] {
			return false
		}
		seen[id] = true
		return true
	}
	if !check(source, installedUpgradeAgentSize(p)) || !check(c.Files.Target[1], b.TargetAgentSize) ||
		c.Files.Backups[4] != (upgradeJournalStamp{}) || c.Files.Live[4] != (upgradeJournalStamp{}) {
		return false
	}
	for i, sizes := range [][2]int{{len(p.NodeUnit), len(target.NodeUnit)}, {len(p.HelperUnit), len(target.HelperUnit)}, {len(from), len(to)}} {
		if !check(c.Files.Backups[i+1], int64(sizes[0])) || !check(c.Files.Live[i+1], int64(sizes[1])) {
			return false
		}
	}
	return true
}
