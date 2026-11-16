package checkpoint

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func disposedOwnershipFixture(t *testing.T) (*Store, string, Manifest, []ResumeRetirementDisposalReference) {
	t.Helper()
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	identity := resumeIdentity(m)
	if _, _, e := s.ClaimResume(ctx, m.CheckpointID, pin, identity, m.Compatibility); e != nil {
		t.Fatal(e)
	}
	retirement := UnlaunchedResumeRetirement{Version: 1, Resume: identity, ManifestSHA256: pin, ReceiptSHA256: strings.Repeat("3", 64), QuarantineSHA256: strings.Repeat("4", 64), RetainedDiskMiB: 128, RetiredAt: m.CreatedAt.Add(2 * time.Second)}
	if _, e := s.RecordUnlaunchedResumeRetirement(ctx, m.CheckpointID, pin, retirement); e != nil {
		t.Fatal(e)
	}
	refs := []ResumeRetirementDisposalReference{{Version: 1, OperationID: strings.Repeat("5", 32), RetirementSHA256: retirement.SHA256(), ReceiptSHA256: strings.Repeat("6", 64), DisposedAt: retirement.RetiredAt.Add(time.Second)}}
	return s, root, m, refs
}
func TestResumeDisposalExplicitCollectionWithoutInventedExit(t *testing.T) {
	s, root, m, refs := disposedOwnershipFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.Retire(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("legacy retirement accepted v2")
	}
	if _, e := s.Collect(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("legacy collection accepted v2")
	}
	if _, e := s.RetireAfterResumeDisposals(ctx, m.CheckpointID, pin, nil); e == nil {
		t.Fatal("missing disposal refs accepted")
	}
	changed := append([]ResumeRetirementDisposalReference(nil), refs...)
	changed[0].RetirementSHA256 = strings.Repeat("7", 64)
	if _, e := s.RetireAfterResumeDisposals(ctx, m.CheckpointID, pin, changed); e == nil {
		t.Fatal("wrong retired attempt accepted")
	}
	o, e := s.RetireAfterResumeDisposals(ctx, m.CheckpointID, pin, refs)
	if e != nil || o.Phase != "retired" || o.Revision != 4 || o.Resume != nil || o.Runtime != nil || o.ResumeExit != nil {
		t.Fatal("terminal source-only retirement", e)
	}
	if _, e = s.Collect(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("legacy collector bypassed refs")
	}
	if _, e = os.Stat(filepath.Join(root, m.CheckpointID, MemoryFileName)); e != nil {
		t.Fatal("payload removed before authorized collection", e)
	}
	r, e := s.CollectAfterResumeDisposals(ctx, m.CheckpointID, pin, refs)
	if e != nil || !r.Valid() || r.Version != 2 || !sameResumeDisposals(r.ResumeDisposals, refs) {
		t.Fatal("typed collection", e)
	}
	replay, e := s.CollectAfterResumeDisposals(ctx, m.CheckpointID, pin, refs)
	if e != nil || !replay.CollectedAt.Equal(r.CollectedAt) {
		t.Fatal("exact replay", e)
	}
	changed = append([]ResumeRetirementDisposalReference(nil), refs...)
	changed[0].ReceiptSHA256 = strings.Repeat("8", 64)
	if _, e = s.CollectAfterResumeDisposals(ctx, m.CheckpointID, pin, changed); e == nil {
		t.Fatal("changed proof replay accepted")
	}
}
func TestResumeDisposalCollectionPartialReplayRequiresSameProof(t *testing.T) {
	s, root, m, refs := disposedOwnershipFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.RetireAfterResumeDisposals(ctx, m.CheckpointID, pin, refs); e != nil {
		t.Fatal(e)
	}
	interrupted := errors.New("durable partial collection")
	if _, e := s.collectWithIntegrityAndDisposals(ctx, m.CheckpointID, pin, nil, refs, func(stage string) error {
		if stage == "after-unlink-"+RootFileName {
			return interrupted
		}
		return nil
	}); !errors.Is(e, interrupted) {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(root, m.CheckpointID, RootFileName)); !os.IsNotExist(e) {
		t.Fatal("boundary did not unlink root", e)
	}
	if _, e := s.Collect(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("legacy replay crossed typed intent")
	}
	if r, e := s.CollectAfterResumeDisposals(ctx, m.CheckpointID, pin, refs); e != nil || !r.Valid() {
		t.Fatal("typed partial repair", e)
	}
}
