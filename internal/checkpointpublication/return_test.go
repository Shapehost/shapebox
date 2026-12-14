package checkpointpublication

import (
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func TestReturnEvidence(t *testing.T) {
	f := plannedFence(t)
	c := newCrossHostFixture(t)
	c.target.Member = f.i.Source
	a := checkpoint.RelinquishedCollectionAuthority{
		OperationID: strings.Repeat("9", 32), ReleaseCommandSHA256: classFixtureHash("release"),
		SourceFenceSHA256: classFixtureHash("source fence"), RelinquishOperationID: f.i.RelinquishOperationID,
		OwnershipSHA256: f.r.OwnershipSHA256, ManifestSHA256: f.m.SHA256(), DurableManifestSHA256: f.pin,
	}
	receipt := checkpoint.RelinquishedCollectionReceipt{Version: 4, Manifest: f.m, Ownership: f.r.Ownership, Authority: a, CollectedAt: f.i.CheckedAt.UTC()}
	accepted := f.i.CheckedAt.Add(time.Minute)
	review := ReturnReview{Source: f.i.Source, CheckpointID: f.i.CheckpointID, SourceFenceSHA256: a.SourceFenceSHA256,
		CollectionSHA256: ReturnCollectionSHA256(receipt), ClassSHA256: c.target.QualifiedClassSHA256, Pool: c.pool,
		CollectionAcceptedAt: accepted, RequalifiedAt: accepted.Add(time.Minute), CheckedAt: accepted.Add(2 * time.Minute),
		AuditedAdmin: true, Current: true, NoLiveAttempt: true, MarkerAbsent: true, Unconsumed: true}
	check := func() error {
		return CheckReturnEvidence(f.m, f.pin, c.platform, c.pool, c.target, f.i, f.h, f.r, a, receipt, review)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	if err := c.check(); err != ErrSourceHost {
		t.Fatal("ordinary path waived", err)
	}
	for name, change := range map[string]func(){
		"revoked":                func() { f.i.RevokedAt = f.i.CheckedAt },
		"unreachable":            func() { f.h.Reachable = false },
		"missing relinquishment": func() { f.r.DurablyRelinquished = false },
		"missing release":        func() { a = checkpoint.RelinquishedCollectionAuthority{} },
		"missing receipt":        func() { receipt = checkpoint.RelinquishedCollectionReceipt{}; review.CollectionSHA256 = "" },
		"wrong receipt":          func() { receipt.CollectedAt = receipt.CollectedAt.Add(time.Second) },
		"other fence":            func() { review.SourceFenceSHA256 = classFixtureHash("other") },
		"other release":          func() { a.OperationID = strings.Repeat("8", 32) },
		"another checkpoint":     func() { review.CheckpointID = strings.Repeat("8", 32) },
		"other class":            func() { review.ClassSHA256 = classFixtureHash("other") },
		"other pool":             func() { review.Pool = "pool2" },
		"other host":             func() { c.target.Member.HostID = classFixtureHash("other") },
		"other node":             func() { c.target.Member.NodeID = strings.Repeat("8", 32) },
		"wrong review":           func() { review.Source.HostID = classFixtureHash("other") },
		"changed platform":       func() { c.target.Observed.KVMPlatformSHA256 = classFixtureHash("other") },
		"no capacity":            func() { c.target.Capacity = false },
		"draining":               func() { c.target.Draining = true },
		"maintenance":            func() { c.target.Maintenance = true },
		"unverified":             func() { c.target.Stack.State = "" },
		"import disabled":        func() { c.target.CheckpointImport = 0 },
		"no admin":               func() { review.AuditedAdmin = false },
		"stale review":           func() { review.Current = false },
		"early collection":       func() { review.CollectionAcceptedAt = f.i.CheckedAt },
		"early requalification":  func() { review.RequalifiedAt = accepted },
		"future review":          func() { review.CheckedAt = accepted },
		"live attempt":           func() { review.NoLiveAttempt = false },
		"consumed":               func() { review.Unconsumed = false },
		"marker":                 func() { review.MarkerAbsent = false },
	} {
		t.Run(name, func(t *testing.T) {
			oldF, oldC, oldA, oldReceipt, oldReview := f, c, a, receipt, review
			defer func() { f, c, a, receipt, review = oldF, oldC, oldA, oldReceipt, oldReview }()
			change()
			if err := check(); err == nil {
				t.Fatal("unsafe return accepted")
			}
		})
	}
}
