//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"maps"
	"os"
	"reflect"
	"sync/atomic"

	"github.com/shapehost/shapebox/internal/release"
	"golang.org/x/sys/unix"
)

const ins01StageScratch = "/root/ins01vm"
const ins01StageAgent = "stage-r2/bin/node-agent"

// Private disposable guest only. Prepare before the short writer window,
// under the same protected pair and namespace as the installation review.
// Only the exclusive extraction may write, never under /opt or DATA.
type ins01StageInput struct {
	root, source        *os.File
	stamp, installed    upgradeJournalStamp
	from, old, manifest string
	candidate           ins01VerifiedRelease
	used                *atomic.Bool
}

func prepareINS01StageInput(ctx context.Context, first ins01VMFirst, a upgradeReleaseArchive) (*ins01StageInput, error) {
	r := first.review
	base := ins01PairDir + "/" + ins01PairBase(ins01R2)
	if upgradeReviewExpired(ctx) || os.Geteuid() != 0 || !first.cycleApproved() || !first.live.process.pinned() ||
		first.live.process.executable != first.live.nodeProcess.executable || !validHash(first.plan.Digest) ||
		len(a.Key) != ed25519.PublicKeySize || release.KeyID(a.Key) != r.Publisher ||
		a.Manifest != base+".manifest.json" || a.Signature != base+".manifest.sig" || a.Archive != base+".tar.gz" {
		return nil, ErrRecoveryRequired
	}
	if _, ok := ctx.Deadline(); !ok || rootPath(ins01StageScratch, true) != nil ||
		rootPath(a.Manifest, false) != nil || rootPath(a.Signature, false) != nil || rootPath(a.Archive, false) != nil {
		return nil, ErrRecoveryRequired
	}
	root, err := os.Open(ins01StageScratch)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	keep := false
	defer func() {
		if !keep {
			root.Close()
		}
	}()
	var st unix.Stat_t
	if _, ok := ownerDirectoryStamp(root); !ok ||
		unix.Fstatat(int(root.Fd()), "stage-r2", &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return nil, ErrRecoveryRequired
	}
	a.Key = bytes.Clone(a.Key)
	r2, ok := r.verify(ctx, a.Key, ins01R2, r.R2)
	if !ok || r2.compat.Record.NodeRollbackFloor != ins01R1 || upgradeReviewExpired(ctx) || !rollbackRootMatches(root, ins01StageScratch) {
		return nil, ErrRecoveryRequired
	}
	want := release.Expectation{
		Version: ins01R2, OS: "linux", Arch: "amd64", MinSecurityEpoch: r.MinSecurityEpoch,
		ExpectedSourceCommit: r.R2.Source, ExpectedArchiveSHA256: r.R2.Archive,
	}
	m, c, err := release.ExtractWithCompat(ctx, a.Manifest, a.Signature, a.Archive, a.Key, want, ins01StageScratch+"/stage-r2")
	if err != nil || !reflect.DeepEqual(m, r2.manifest) || !reflect.DeepEqual(c, r2.compat) ||
		rootPath(ins01StageScratch+"/"+ins01StageAgent, false) != nil || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	fd, err := interruptedOpen(int(root.Fd()), ins01StageAgent, 0)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	in := &ins01StageInput{
		root: root, source: os.NewFile(uintptr(fd), ins01StageScratch+"/"+ins01StageAgent),
		installed: first.live.process.executable, from: first.plan.Digest, old: first.plan.Agent.SHA256,
		manifest: r.R2.Manifest, candidate: r2, used: new(atomic.Bool),
	}
	if unix.Fstat(fd, &st) == nil {
		in.stamp = interruptedStamp(st)
	}
	if !in.intact(ctx) || streamUpgradeAgent(ctx, in.source, io.Discard, r2.agent.SHA256, r2.agent.Size) != nil || !in.intact(ctx) {
		in.source.Close()
		return nil, ErrRecoveryRequired
	}
	keep = true
	return in, nil
}

func (in *ins01StageInput) close() error {
	a, b := in.source.Close(), in.root.Close()
	if a != nil || b != nil {
		return ErrRecoveryRequired
	}
	return nil
}

// Reopen beneath the same private directory without following links or
// crossing mounts. A renamed replacement with identical bytes still fails.
func (in *ins01StageInput) sameSource() bool {
	var held, named unix.Stat_t
	if in.source == nil || in.root == nil || in.stamp.Ino == 0 || in.stamp.Size != in.candidate.agent.Size ||
		unix.Fstat(int(in.source.Fd()), &held) != nil || held.Mode != unix.S_IFREG|0755 ||
		held.Uid != 0 || held.Gid != 0 || held.Nlink != 1 || interruptedStamp(held) != in.stamp {
		return false
	}
	fd, err := openOwnerFile(in.root, ins01StageAgent, unix.O_PATH)
	if err != nil {
		return false
	}
	err = unix.Fstat(fd, &named)
	return unix.Close(fd) == nil && err == nil && interruptedStamp(named) == in.stamp
}

func (in *ins01StageInput) intact(ctx context.Context) bool {
	if in == nil || upgradeReviewExpired(ctx) || in.root == nil || in.root.Name() != ins01StageScratch {
		return false
	}
	_, ok := ownerDirectoryStamp(in.root)
	return ok && in.sameSource() && !upgradeReviewExpired(ctx)
}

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
