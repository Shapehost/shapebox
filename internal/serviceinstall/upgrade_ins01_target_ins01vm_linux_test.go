//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage

package serviceinstall

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
	"golang.org/x/sys/unix"
)

func TestINS01StageSignedTarget(t *testing.T) {
	approved, review, _ := writerIntentFixture(t)
	var plan upgradeJournalPlan
	var e upgradePlanEvidence
	if !review.proposal.canonicalRecords(&plan, &e) {
		t.Fatal("invalid writer fixture")
	}
	pin := approved.operator.Release
	a := review.input.catalog.Releases[pin.ManifestSHA256]
	m, c, digests, err := release.VerifyWithDigests(t.Context(), a.Manifest, a.Signature, a.Archive, a.Key, release.Expectation{
		Version: pin.Version, OS: "linux", Arch: "amd64", MinSecurityEpoch: *e.SecurityFloor,
	})
	journalOK(t, err)
	agent, ok := release.UpgradeNodeAgent(m, c, plan.Authorization.Payload.CPSchemaVersion)
	in := &ins01StageInput{candidate: ins01VerifiedRelease{m, c, agent}, from: e.Installed.Digest,
		old: approved.sourceAgent, manifest: digests.ManifestSHA256, used: new(atomic.Bool)}
	if !ok || digests.SignatureSHA256 != approved.signature || !in.matches(plan, e) {
		t.Fatal("refused independently verified target")
	}
	for _, name := range []string{"old", "size", "agent", "manifest", "compat", "grant", "rollback"} {
		p, evidence := plan, e
		switch name {
		case "old":
			p.Binding.FromPlanSHA256 = p.Binding.ManifestSHA256
		case "size":
			p.Binding.TargetAgentSize++
		case "agent":
			p.Binding.TargetAgentSHA256 = approved.sourceAgent
		case "manifest":
			p.Binding.ManifestSHA256 = approved.source.ManifestSHA256
		case "compat":
			evidence.Compat = nil
		case "grant":
			p.Authorization.Payload.Artifacts.Helper = approved.sourceAgent
		case "rollback":
			p.Binding.AcknowledgeNoAutomaticRollback = false
		}
		if in.matches(p, evidence) {
			t.Fatal("accepted drift", name)
		}
	}
	alias := *in
	if cp, err := in.begin(nil, nil, upgradeHistoricalProof{}, upgradeDestinationStamps{}, "", nil); cp != nil ||
		err != ErrRecoveryRequired || !alias.used.Load() {
		t.Fatal("invalid attempt did not consume input")
	}
}

func TestINS01StageSourceIdentity(t *testing.T) {
	for _, name := range []string{"replace", "mode", "link", "missing"} {
		t.Run(name, func(t *testing.T) {
			if os.Geteuid() != 0 {
				t.Skip("requires root-owned fixture")
			}
			root, err := os.Open(t.TempDir())
			journalOK(t, err)
			defer root.Close()
			path := filepath.Join(root.Name(), ins01StageAgent)
			journalOK(t, os.MkdirAll(filepath.Dir(path), 0755))
			journalOK(t, exclusive(path, []byte("new"), 0755))
			journalOK(t, os.Chown(path, 0, 0))
			fd, err := interruptedOpen(int(root.Fd()), ins01StageAgent, 0)
			journalOK(t, err)
			source := os.NewFile(uintptr(fd), path)
			defer source.Close()
			var st unix.Stat_t
			journalOK(t, unix.Fstat(fd, &st))
			in := &ins01StageInput{root: root, source: source, stamp: interruptedStamp(st)}
			in.candidate.agent.Size = 3
			if !in.sameSource() {
				t.Fatal("lost original")
			}
			switch name {
			case "replace":
				journalOK(t, exclusive(path+".new", []byte("new"), 0755))
				journalOK(t, os.Rename(path+".new", path))
			case "mode":
				journalOK(t, os.Chmod(path, 0555))
			case "link":
				journalOK(t, os.Link(path, path+".link"))
			case "missing":
				journalOK(t, os.Rename(path, path+".moved"))
			}
			if in.sameSource() {
				t.Fatal("accepted changed source")
			}
		})
	}
}

func TestINS01StageSyncIdentities(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned release fixtures")
	}
	f := newUpgradeFixture(t)
	opt := upgradeFixtureOpt(t)
	old := fixtureInstalledAgent(t, opt, f)
	raw := string(upgradeJSON(t, upgradeJournalPlan{Version: 1, Binding: f.b}))
	cp := ins01StageCopy{
		ins01StageInput: &ins01StageInput{old: f.e.Installed.Agent.SHA256},
		releases:        interruptedReleases{opt: opt},
		reviewed:        hash([]byte(raw)),
		records:         map[string]string{"plan.json": raw},
	}
	before, err := cp.scan(t.Context(), true)
	journalOK(t, err)
	cp.before = before
	// Model only a private fixture directory. Never invoke the copier.
	dir := filepath.Join(filepath.Dir(filepath.Dir(old)), f.b.TargetAgentSHA256)
	upgradeFixtureReleaseDir(t, dir)
	if _, err := cp.scan(t.Context(), false); err != ErrRecoveryRequired {
		t.Fatal("accepted interrupted empty destination")
	}
	path := filepath.Join(dir, "node-agent")
	journalOK(t, exclusive(path, []byte("new"), 0555))
	journalOK(t, os.Chown(path, 0, 0))
	got, err := cp.scan(t.Context(), true)
	journalOK(t, err)
	agent, digest, parent := got.target[1], got.target[0], got.parents[2]
	if before.targetPresent || !got.targetPresent || cp.acceptSync(got, digest) {
		t.Fatal("invalid initial state or sync order")
	}
	for _, change := range []*upgradeJournalStamp{&got.parents[0], &got.parents[1], &got.parents[2], &got.installed[1]} {
		change.Ino++
		if cp.acceptSync(got, agent) {
			t.Fatal("accepted replacement before sync")
		}
		change.Ino--
	}
	if !cp.acceptSync(got, agent) {
		t.Fatal("refused executable")
	}
	swapped := got
	swapped.target[0].Ino++
	if cp.acceptSync(swapped, swapped.target[0]) || !cp.acceptSync(got, digest) ||
		!cp.acceptSync(got, parent) || cp.acceptSync(got, parent) || cp.synced != got {
		t.Fatal("directory binding or repeated sync")
	}
}
