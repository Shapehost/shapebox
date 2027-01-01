//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage

package serviceinstall

import (
	"context"
	"maps"
	"os"
	"reflect"

	"golang.org/x/sys/unix"
)

// The writer owns the authenticated intent, one-use permission and locks.
// Only that synchronous writer may use this handle. A failed begin consumes it.
type ins01StageCopy struct {
	*ins01StageInput
	releases interruptedReleases
	before   interruptedReleaseStamps
	synced   interruptedReleaseStamps
	reviewed string
	records  map[string]string
	checks   int
	syncs    int
	done     bool
}

func (in *ins01StageInput) begin(ctx context.Context, opt *os.File, proof upgradeHistoricalProof, original upgradeDestinationStamps, reviewed string, records map[string]string) (*ins01StageCopy, error) {
	if in == nil || in.used == nil || !in.used.CompareAndSwap(false, true) || !in.intact(ctx) || !rollbackRootMatches(opt, "/opt") ||
		len(records) != 2 || len(records["intent.json"]) == 0 || len(records["intent.json"]) > maxJSON || proof.IntentTime.IsZero() {
		return nil, ErrRecoveryRequired
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, ErrRecoveryRequired
	}
	var plan upgradeJournalPlan
	raw := records["plan.json"]
	if !canonicalUpgradeRecord(raw, &plan) || plan.Version != 1 || hash([]byte(raw)) != reviewed ||
		!in.matches(plan, proof.upgradePlanEvidence) || original.installed[1] != in.installed ||
		in.installed.Size != installedUpgradeAgentSize(proof.Installed) {
		return nil, ErrRecoveryRequired
	}
	cp := &ins01StageCopy{ins01StageInput: in, releases: interruptedReleases{opt: opt}, reviewed: reviewed, records: maps.Clone(records)}
	before, err := cp.scan(ctx, true)
	if err != nil || before.targetPresent || before.installed != original.installed ||
		before.parents[1] != original.parents[0] || before.parents[2] != original.parents[1] || !in.intact(ctx) {
		return nil, ErrRecoveryRequired
	}
	cp.before = before
	return cp, nil
}

func (in *ins01StageInput) matches(plan upgradeJournalPlan, e upgradePlanEvidence) bool {
	b, a := plan.Binding, in.candidate.agent
	return b.FromPlanSHA256 == in.from && e.Installed.Digest == in.from && e.Installed.Agent.SHA256 == in.old &&
		plan.Authorization.Payload.ManifestSHA256 == in.manifest && plan.Authorization.Payload.Artifacts.Helper == a.SHA256 &&
		b.ManifestSHA256 == in.manifest && b.TargetAgentSHA256 == a.SHA256 && b.TargetAgentSize == a.Size &&
		b.AcknowledgeNoAutomaticRollback && !b.AcknowledgeStopped && !b.AcknowledgeDowngrade &&
		reflect.DeepEqual(e.Manifest, in.candidate.manifest) && reflect.DeepEqual(e.Compat, in.candidate.compat) &&
		checkUpgradeRelease(b, plan.Authorization.Payload, e) == nil
}

func (cp *ins01StageCopy) scan(ctx context.Context, verify bool) (interruptedReleaseStamps, error) {
	return cp.releases.scanRecords(ctx, cp.old, cp.reviewed, cp.records, verify)
}

// Last check in the caller's writing guard. The first two calls from
// stageUpgradeRelease bracket its source hash and precede its only mkdir.
// Its own intact check protects the intermediate, partially copied file.
func (cp *ins01StageCopy) check(ctx context.Context) error {
	if cp.done || !cp.intact(ctx) || !rollbackRootMatches(cp.releases.opt, "/opt") {
		cp.done = true
		return ErrRecoveryRequired
	}
	if cp.checks < 2 {
		got, err := cp.scan(ctx, false)
		if err != nil || got != cp.before {
			cp.done = true
			return ErrRecoveryRequired
		}
		cp.checks++
	}
	return nil
}

// Observe the caller's three actual sync descriptors. This neither performs
// nor substitutes for Sync. Preserve the digest directory as well as the
// executable since stageUpgradeRelease returns only the executable stamp.
func (cp *ins01StageCopy) observeSync(ctx context.Context, file *os.File) error {
	if cp.done || cp.checks != 2 || cp.syncs >= 3 || file == nil || cp.check(ctx) != nil {
		cp.done = true
		return ErrRecoveryRequired
	}
	current, err := cp.scan(ctx, false)
	var st unix.Stat_t
	if err != nil || unix.Fstat(int(file.Fd()), &st) != nil || !cp.acceptSync(current, interruptedStamp(st)) {
		cp.done = true
		return ErrRecoveryRequired
	}
	return nil
}

func (cp *ins01StageCopy) acceptSync(got interruptedReleaseStamps, descriptor upgradeJournalStamp) bool {
	old, now := cp.before.parents[2], got.parents[2]
	if !got.targetPresent || got.installed != cp.before.installed || got.parents[0] != cp.before.parents[0] ||
		got.parents[1] != cp.before.parents[1] || old.Dev != now.Dev || old.Ino != now.Ino ||
		cp.syncs != 0 && got != cp.synced || cp.syncs >= 3 ||
		descriptor != [...]upgradeJournalStamp{got.target[1], got.target[0], now}[cp.syncs] {
		return false
	}
	cp.synced = got
	cp.syncs++
	return true
}

// Call only after a successful return from the production copier. Rehash
// both executables and independently reopen all names before returning pins.
func (cp *ins01StageCopy) confirm(ctx context.Context, target upgradeJournalStamp) (interruptedReleaseStamps, error) {
	var zero interruptedReleaseStamps
	if cp.done || cp.syncs != 3 || target != cp.synced.target[1] || cp.check(ctx) != nil {
		cp.done = true
		return zero, ErrRecoveryRequired
	}
	cp.done = true // Terminal even if either subsequent inspection fails.
	first, err := cp.scan(ctx, true)
	if err != nil || first != cp.synced {
		return zero, ErrRecoveryRequired
	}
	last, err := cp.scan(ctx, false)
	if err != nil || last != first || !cp.intact(ctx) || !rollbackRootMatches(cp.releases.opt, "/opt") {
		return zero, ErrRecoveryRequired
	}
	return last, nil
}
