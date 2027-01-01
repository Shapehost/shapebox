//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"testing"
	"time"
)

func TestINS01CrashServicesRefuseReuse(t *testing.T) {
	var s ins01CrashServices
	if s.start(t.Context(), nil) != ErrRecoveryRequired || !s.used.Load() || s.Why == "" {
		t.Fatal("invalid start did not close the attempt")
	}
	first := s.Why
	if s.start(t.Context(), &ins01CrashRestore{}) != ErrRecoveryRequired || s.Why != first ||
		s.Selector != nil || s.Hold != nil || s.Check != nil || !s.VerifiedAt.IsZero() {
		t.Fatal("reused attempt or returned unverified service health")
	}
}

// Use a signed source and target. Only a fresh cgroup inode can change.
func TestINS01CrashServicesGeneration(t *testing.T) {
	f := newUpgradeFixture(t)
	f.e.Installed.Config.ResourceEnvelope = false
	f.e.Installed = sealFixture(f.e.Installed)
	f.b.FromPlanSHA256 = f.e.Installed.Digest
	f.e.Generation.ResourceEnvelope = nil
	f.b.GenerationSHA256 = f.e.Generation.SHA256()
	f.a.GenerationSHA256 = f.b.GenerationSHA256
	var auth upgradeAuthorization
	if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
		t.Fatal("invalid authorization")
	}
	r := ins01CrashRestore{proof: upgradeHistoricalProof{f.e, f.now}, plan: upgradeJournalPlan{1, f.b, auth}}
	a := ins01CrashStart{r: &r}
	before := r.proof.Generation
	after := before
	after.CgroupInode++
	if !a.matchesGeneration(after.CgroupInode, after.SHA256()) || a.matchesGeneration(0, after.SHA256()) ||
		a.matchesGeneration(before.CgroupInode, before.SHA256()) || a.matchesGeneration(after.CgroupInode, before.SHA256()) {
		t.Fatal("wrong restored inode comparison")
	}
	after.CgroupDevice++
	if a.matchesGeneration(after.CgroupInode, after.SHA256()) {
		t.Fatal("different cgroup device accepted")
	}
}

// Only the journal and lock readers run here. Never touch service jobs.
func TestINS01CrashServicesPrefix(t *testing.T) {
	c := newLockedCatalogFixture(t, "initial")
	prior, tail := interruptedUpgradeFixture(t, c.f, 7)
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) {
		t.Fatal("invalid fixture plan")
	}
	restored, stage, _ := legacyRestartWriter(t, c.f, 7, c.j.data)
	in := upgradeCompletionInput{stage: stage, reviewed: tail.Reviewed, settled: prior}
	for i := 0; i < 7; i++ {
		in.prior = append(in.prior, tail.Proof.IntentTime.Add(time.Duration(i)*time.Second))
	}
	restored.intentAt = in.prior[6].Add(time.Second)
	r := ins01CrashRestore{roots: &upgradeServiceRoots{data: c.j.data}, in: in, plan: plan, proof: tail.Proof,
		restored: restored, held: func(ctx context.Context) error {
			if upgradeReviewExpired(ctx) {
				return ErrRecoveryRequired
			}
			_, err := lockedUpgradeDataStamp(c.j.data)
			return err
		}}
	a := ins01CrashStart{r: &r}
	journalOK(t, a.prefix(t.Context()))
	when := restored.intentAt
	restored.intentAt = in.prior[6].Add(-time.Microsecond)
	if a.prefix(t.Context()) == nil {
		t.Fatal("rollback predates the swapped stage")
	}
	restored.intentAt = when
	r.in.prior = in.prior[:6]
	if a.prefix(t.Context()) == nil {
		t.Fatal("missing swapped observation")
	}
	r.in.prior = in.prior
	r.restored.journal.records[tail.Directory]["rollback_intent.json"] += " "
	if a.prefix(t.Context()) == nil {
		t.Fatal("accepted a different journal")
	}
}
