//go:build linux

package serviceinstall

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Compare a complete scanUpgradeJournal(data, nil) with the independently
// pinned checkpoint and receipt. The caller verifies the owner, decision and
// live installation separately. No history head or launch authority is issued.
func verifyRebootJournal(j *upgradeJournalSnapshot, c rebootCheckpoint, proof upgradeHistoricalProof, want RebootVerification) (upgradeJournalPlan, upgradegrant.RebootRollbackReceipt, error) {
	refuse := func() (upgradeJournalPlan, upgradegrant.RebootRollbackReceipt, error) {
		return upgradeJournalPlan{}, upgradegrant.RebootRollbackReceipt{}, ErrRecoveryRequired
	}
	dir := "0001-" + c.Stop.Plan
	p := proof.Installed
	if j == nil || !want.Valid() || c.Version != 1 || !c.Stop.valid() || c.Stop.Signal != 9 ||
		p.Config.Installer.EnableService || p.Forwarding != nil || p.Config.ResourceEnvelope || proof.Generation.ResourceEnvelope != nil ||
		proof.Consumed == nil || len(proof.Consumed) != 0 || proof.Host.DataDir != p.Config.Installer.DataDir ||
		len(j.attempts) != 1 || j.attempts[0] != dir || len(j.records) != 1 || len(j.records[dir]) != 10 ||
		len(j.install) != 2 || !rebootJournalStamps(j, c, proof.Host.DataDir, dir) {
		return refuse()
	}
	records := j.records[dir]
	raw := []byte(records["receipt.json"])
	r, ok := upgradegrant.ParseRebootRollbackReceipt(raw)
	q := rebootDecision{Checkpoint: want.CheckpointSHA256, OperatorIntent: want.OperatorIntentSHA256,
		Plan: c.Stop.Plan, PreviousBootID: proof.Generation.BootID, BootID: r.BootID, Decision: r.DecisionSHA256}
	if !ok || hash(raw) != want.ReceiptSHA256 || !q.valid() || r.CheckpointSHA256 != want.CheckpointSHA256 ||
		r.QualificationSHA256 != want.QualificationSHA256 || r.PreviousBootID != proof.Generation.BootID ||
		r.HelperInvocation == c.PreviousHelper || r.HelperInvocation == c.PreviousNode ||
		r.NodeInvocation == c.PreviousHelper || r.NodeInvocation == c.PreviousNode ||
		r.HeartbeatSequence != c.Baseline.Sequence+1 || !r.RecoveredAt.After(c.Baseline.CapturedAt) ||
		!r.VerifiedAt.Before(proof.CertificateExpires) || proof.IntentTime != c.Times[0] ||
		!slices.Equal(r.Evidence.StageTimes[:7], c.Times[:]) {
		return refuse()
	}

	// The seven original links and rollback intent use the existing
	// interruption verifier, including the grant at the original intent
	// time, rollback floors and refusal of a state-writing candidate.
	prior := upgradeReplayHistory{InstallReceiptSHA256: proof.HeadReceiptSHA256, Attempts: []upgradeReplayAttempt{}, PendingResolved: true}
	tail := upgradeInterruptedTail{NodeID: proof.NodeID, Reviewed: c.Stop.Plan, Directory: dir, Proof: proof,
		Records: maps.Clone(records), Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}
	delete(tail.Records, "receipt.json")
	var plan upgradeJournalPlan
	if checkUpgradeRollbackIntent(prior, tail) != nil || !canonicalUpgradeRecord(records["plan.json"], &plan) ||
		proof.IntentTime.Before(plan.Authorization.Payload.IssuedAt) || hash([]byte(records["swapped.json"])) != c.Stop.LastStage ||
		hash([]byte(records["rollback_intent.json"])) != r.LastStageSHA256 {
		return refuse()
	}
	b := plan.Binding
	if r.Binding.FromReceiptSHA256 != proof.HeadReceiptSHA256 || r.Binding.PlanSHA256 != c.Stop.Plan ||
		r.Binding.AuthorizationSHA256 != b.AuthorizationSHA256 || c.Stop.Authorization != b.AuthorizationSHA256 ||
		r.Evidence.FromGenerationSHA256 != b.GenerationSHA256 || c.Stop.Generation != b.GenerationSHA256 ||
		r.Evidence.ToManifestSHA256 != b.ManifestSHA256 || !rebootInstallMatches(j.install, c, proof, b, r.Evidence.Files) {
		return refuse()
	}
	genesis := initialUpgradeIssuerHead(proof.NodeID, proof.HeadReceiptSHA256)
	head := upgradeIssuerHead{1, hash([]byte(c.Issuer))}
	used := upgradeConsumption{b.AuthorizationSHA256: plan.Authorization.Payload.ID}
	if verifyUpgradeIssuerHistory(proof.NodeID, proof.HeadReceiptSHA256, proof.RuntimeTrust, genesis, head, []string{c.Issuer}, used) != nil {
		return refuse()
	}
	return plan, r, nil
}

// The original completion records the source executable and agent state.
// Restoring the preflight and both units creates new inodes. Compare their
// original contents here and leave the new identities to the live reader.
func rebootInstallMatches(install map[string]string, c rebootCheckpoint, proof upgradeHistoricalProof, b upgradePlanBinding, files []upgradegrant.ReceiptFile) bool {
	p := proof.Installed
	raw := install["complete.json"]
	if len(files) != 4 || hash([]byte(raw)) != proof.HeadReceiptSHA256 || DecodeInstallIntent(p, []byte(install["intent.json"])) != nil {
		return false
	}
	done, err := DecodeInstallCompletion(p, []byte(raw))
	if err != nil || !reflect.DeepEqual(done.ResumeRetirementPolicy, p.Config.ResumeRetirementPolicy) ||
		!ticketRecordsCoherent("", done.Files, done.State, done.MountTarget) ||
		done.State.Device != c.Agent.Dev || done.State.Inode != c.Agent.Ino {
		return false
	}
	canonical, err := json.Marshal(done)
	if err != nil || string(canonical) != raw {
		return false
	}
	source, target := c.Files.Source[1], c.Files.Target[1]
	if source.Size != installedUpgradeAgentSize(p) || target.Size != b.TargetAgentSize ||
		files[3].SHA256 != b.TargetAgentSHA256 || files[3].Device != target.Dev || files[3].Inode != target.Ino {
		return false
	}
	for _, file := range done.Files {
		if file.Path == installedAgentPath(p) && (file.Device != source.Dev || file.Inode != source.Ino) {
			return false
		}
		for _, restored := range files[:3] {
			if file.Path == restored.Path && file.SHA256 != restored.SHA256 {
				return false
			}
		}
	}
	return true
}

// The interrupted observer scanned the installation and the first eight
// records. Only the attempt directory changes when recovery appends two
// files. The full scan additionally observes the empty staging directory
// and the agent directory, whose metadata changes on heartbeat persistence.
func rebootJournalStamps(j *upgradeJournalSnapshot, c rebootCheckpoint, root, dir string) bool {
	install, journal := root+"/service-install", root+"/service-upgrade"
	active := journal + "/" + dir
	agent := j.stamps[root+"/service-agent"]
	if len(c.Stamps) != 13 || len(j.stamps) != len(c.Stamps)+4 || j.stamps[root+"/"+terminalStageName].Ino == 0 ||
		agent.Ino == 0 || agent.Dev != c.Agent.Dev || agent.Ino != c.Agent.Ino {
		return false
	}
	for _, path := range []string{install, journal, active} {
		old, current := c.Stamps[path], j.stamps[path]
		if old.Ino == 0 || current.Ino != old.Ino || current.Dev != old.Dev || path != active && current != old {
			return false
		}
	}
	for name, raw := range j.install {
		path := install + "/" + name
		if stamp := j.stamps[path]; stamp.Ino == 0 || stamp.Size != int64(len(raw)) || stamp != c.Stamps[path] {
			return false
		}
	}
	for name, raw := range j.records[dir] {
		path := active + "/" + name
		stamp := j.stamps[path]
		if stamp.Ino == 0 || stamp.Size != int64(len(raw)) ||
			name != "rollback_intent.json" && name != "receipt.json" && stamp != c.Stamps[path] {
			return false
		}
	}
	return true
}
