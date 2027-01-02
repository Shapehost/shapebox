//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// INS01RebootOrder comes from the independent VM operator after inspecting
// the powered-off installation. The occupied intent commitment comes from
// the separate operator disk, never from a guest-supplied path.
type INS01RebootOrder struct {
	Checkpoint, OperatorIntent, Plan, PreviousBootID, BootID, Decision string
}

func (q INS01RebootOrder) valid() bool {
	if !validHash(q.Checkpoint) || !validHash(q.OperatorIntent) || !validHash(q.Plan) || !validHash(q.Decision) ||
		q.Checkpoint == q.OperatorIntent || q.Checkpoint == q.Plan || q.Plan == q.OperatorIntent ||
		!bootPattern.MatchString(q.PreviousBootID) || !bootPattern.MatchString(q.BootID) || q.PreviousBootID == q.BootID {
		return false
	}
	const domain = "shapebox/ins01-reboot-rollback/v1\x00"
	return q.Decision == hash([]byte(domain+q.Checkpoint+q.OperatorIntent+q.Plan+q.PreviousBootID+q.BootID))
}

// The witness includes a plan, the public historical observation and every
// file stamp. Its constituent documents have independent bounds. Keep the
// smaller, single-record journal limit unchanged.
func canonicalRebootDocument(raw []byte, limit int, dst any) bool {
	if len(raw) == 0 || len(raw) > limit || decode(raw, dst) != nil {
		return false
	}
	b, err := json.Marshal(dst)
	return err == nil && bytes.Equal(raw, b)
}

func (q INS01RebootOrder) read(dir *os.File, now time.Time) (rebootCheckpoint, upgradeHistoricalProof, ownerAttemptRecord, error) {
	var c rebootCheckpoint
	var p upgradeHistoricalProof
	var a ownerAttemptRecord
	raw, _, err := readRebootEntry(dir, rebootFile, rebootLimit)
	if err != nil || !q.valid() || hash(raw) != q.Checkpoint || !canonicalRebootDocument(raw, rebootLimit, &c) ||
		!canonicalRebootDocument([]byte(c.Historical), 128<<10, &p) || !canonicalUpgradeRecord(c.Owner, &a) ||
		!c.matches(q, p, a, now) {
		return rebootCheckpoint{}, upgradeHistoricalProof{}, ownerAttemptRecord{}, ErrRecoveryRequired
	}
	return c, p, a, nil
}

// Reproduce the original owner's exact bytes using the historical clock.
// Do not call installedLaunchScope here: an expired launch must stay expired.
func (c rebootCheckpoint) matches(q INS01RebootOrder, p upgradeHistoricalProof, a ownerAttemptRecord, now time.Time) bool {
	if c.Version != 1 || !c.Stop.valid() || c.Stop.Signal != 9 || c.Stop.Plan != q.Plan || c.Stop.Generation != p.Generation.SHA256() ||
		c.Certificate == ([32]byte{}) || !validHash(c.IdentitySHA256) || !validHash(c.Trust) ||
		!upgradegrant.ValidServiceInvocation(c.PreviousHelper) || !upgradegrant.ValidServiceInvocation(c.PreviousNode) || c.PreviousHelper == c.PreviousNode ||
		p.Generation.BootID != q.PreviousBootID || p.Host.DataIdentity().BootID != q.PreviousBootID || p.Host.DataDir != ins01InstallerData ||
		p.Installed.Forwarding != nil || p.Installed.Config.ResourceEnvelope || p.Installed.Agent.SHA256 != ins01CycleAgent ||
		p.Generation.HelperSHA256 != ins01CycleAgent || p.IntentTime != c.Times[0] || !now.Before(p.CertificateExpires) || len(p.Consumed) != 0 ||
		!a.Forward.Add(upgradeCleanupGrace).Equal(a.Until) || c.OwnerStamp.Dev != a.Slot.Dev || c.OwnerStamp.Ino != a.Slot.Ino {
		return false
	}
	for i, stamp := range c.Times {
		if stamp.IsZero() || stamp.Location() != time.UTC || stamp.After(now) || !stamp.Before(a.Forward) || i > 0 && stamp.Before(c.Times[i-1]) {
			return false
		}
	}
	raw, err := json.Marshal(p.upgradePlanEvidence)
	if err != nil {
		return false
	}
	scope := upgradeLaunchScope{reviewed: q.Plan, boot: q.PreviousBootID, installation: p.Installed.Digest, node: p.NodeID,
		generation: c.Stop.Generation, dataDir: ins01InstallerData, observation: hash(raw), data: p.Host.DataIdentity(), forward: a.Forward, until: a.Until}
	units := installationUnits(p.Installed)
	if copy(scope.units[:], units) != len(units) || c.Owner != string(scope.ownerRecord(c.Trust, a.Directory, a.Lock, a.Slot)) {
		return false
	}
	return c.Intent == (reservedUpgradeIntent{1, p.NodeID, q.Plan, a.Admission, scope.observation, hash([]byte(c.Historical)), p.IntentTime})
}

func (c rebootCheckpoint) matchesIntent(dir *os.File, q INS01RebootOrder) bool {
	if !q.valid() || c.Stop.Plan != q.Plan {
		return false
	}
	raw, st, err := readRebootEntry(dir, q.Plan+".intent", reservedIntentLimit)
	var record reservedUpgradeIntent
	slot := ownerAttempt{stamp: c.OwnerStamp, raw: c.Owner}
	archive := upgradeIntentArchive{owner: slot.commitment()}
	return err == nil && validHash(archive.owner) && canonicalUpgradeRecord(string(raw), &record) && record == c.Intent &&
		archive.commitment(raw, st) == q.OperatorIntent
}

func (c rebootCheckpoint) verifyJournal(j *upgradeJournalSnapshot, p upgradeHistoricalProof) (upgradeJournalPlan, bool) {
	var plan upgradeJournalPlan
	if j == nil || !maps.Equal(c.Stamps, j.stamps) || len(j.attempts) != 1 || j.attempts[0] != "0001-"+c.Stop.Plan {
		return plan, false
	}
	raw := j.records[j.attempts[0]]["plan.json"]
	if hash([]byte(raw)) != c.Stop.Plan || !canonicalUpgradeRecord(raw, &plan) || plan.Version != 1 ||
		!ins01InterruptPrefix(j, p, c.Stop.Plan, raw, c.Stop.LastStage) || activeRollbackPredecessor(p, 7) != "swapped" {
		return upgradeJournalPlan{}, false
	}
	b := plan.Binding
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || b.AuthorizationSHA256 != c.Stop.Authorization || b.GenerationSHA256 != c.Stop.Generation ||
		b.ManifestSHA256 != ins01LaunchTarget || b.TargetAgentSHA256 != ins01LaunchAgent || b.TargetAgentSize != c.Files.Target[1].Size ||
		validateUpgradePlanAuthority(b, auth, p.upgradePlanEvidence, p.IntentTime) != nil {
		return upgradeJournalPlan{}, false
	}
	genesis := initialUpgradeIssuerHead(p.NodeID, p.HeadReceiptSHA256)
	head := upgradeIssuerHead{1, hash([]byte(c.Issuer))}
	if verifyUpgradeIssuerHistory(p.NodeID, p.HeadReceiptSHA256, p.RuntimeTrust, genesis, head, []string{c.Issuer},
		upgradeConsumption{b.AuthorizationSHA256: plan.Authorization.Payload.ID}) != nil {
		return upgradeJournalPlan{}, false
	}
	return plan, true
}

func (c rebootCheckpoint) verifyReleases(ctx context.Context, p upgradeHistoricalProof) bool {
	inputs, err := readINS01PairInputs(p.Installed, ins01PlanFile)
	if err != nil || inputs[ins01PlanFile].body != c.InitialPlan || inputs[p.Installed.HelperPreflight.Path].body != c.Preflight {
		return false
	}
	raw := inputs[ins01PairDir+"/review.json"].body
	var review ins01PairReview
	if hash([]byte(raw)) != ins01LaunchPair || !strings.HasSuffix(raw, "\n") || !canonicalUpgradeRecord(strings.TrimSuffix(raw, "\n"), &review) ||
		review.CPRelease != ins01R2 || review.PreviousRelease != ins01R1 || review.CPSchemaVersion != 118 || review.MinSecurityEpoch != 0 ||
		review.R1.Manifest != ins01CycleManifest || review.R1.Agent != ins01CycleAgent || review.R2.Manifest != ins01LaunchTarget || review.R2.Agent != ins01LaunchAgent {
		return false
	}
	pub, err := release.ReadTrustedKey(ins01PairDir + "/publisher.pem")
	if err != nil || release.KeyID(pub) != review.Publisher {
		return false
	}
	first, ok := review.verify(ctx, pub, ins01R1, review.R1)
	if !ok || first.agent.Size != installedUpgradeAgentSize(p.Installed) {
		return false
	}
	next, ok := review.verify(ctx, pub, ins01R2, review.R2)
	if !ok || !reflect.DeepEqual(next.manifest, p.Manifest) || !reflect.DeepEqual(next.compat, p.Compat) {
		return false
	}
	again, err := readINS01PairInputs(p.Installed, ins01PlanFile)
	return err == nil && maps.Equal(inputs, again) && !upgradeReviewExpired(ctx)
}
