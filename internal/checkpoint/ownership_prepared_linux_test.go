//go:build linux

package checkpoint

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPreparedClaimRetirementCommitAndSingleUse(t *testing.T) {
	s, _, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	first := resumeIdentity(m)
	owner, _, e := s.ClaimResume(ctx, m.CheckpointID, pin, first, m.Compatibility)
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.PrepareUnlaunchedRetirement(ctx, m, owner)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	receipt := UnlaunchedResumeRetirement{Version: 1, Resume: first, ManifestSHA256: pin, ReceiptSHA256: strings.Repeat("3", 64), QuarantineSHA256: strings.Repeat("4", 64), RetiredAt: m.CreatedAt.Add(2 * time.Second)}
	out, e := p.Commit(ctx, receipt)
	if e != nil || out.Phase != "resume_retryable" {
		t.Fatal("commit", e)
	}
	if _, e = p.Commit(ctx, receipt); e == nil {
		t.Fatal("session reused")
	}
}
func TestPreparedClaimRetirementReplacementRefused(t *testing.T) {
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	first := resumeIdentity(m)
	owner, _, e := s.ClaimResume(ctx, m.CheckpointID, pin, first, m.Compatibility)
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.PrepareUnlaunchedRetirement(ctx, m, owner)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	path := filepath.Join(root, m.CheckpointID, StateFileName)
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path, path+".original"); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	receipt := UnlaunchedResumeRetirement{Version: 1, Resume: first, ManifestSHA256: pin, ReceiptSHA256: strings.Repeat("3", 64), QuarantineSHA256: strings.Repeat("4", 64), RetiredAt: m.CreatedAt.Add(2 * time.Second)}
	if _, e = p.Commit(ctx, receipt); e == nil {
		t.Fatal("same bytes new inode accepted")
	}
}
func TestPreparedClaimRetirementCancellationUnlocks(t *testing.T) {
	s, _, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	first := resumeIdentity(m)
	owner, _, e := s.ClaimResume(ctx, m.CheckpointID, pin, first, m.Compatibility)
	if e != nil {
		t.Fatal(e)
	}
	work, cancel := context.WithCancel(ctx)
	p, e := s.PrepareUnlaunchedRetirement(work, m, owner)
	if e != nil {
		t.Fatal(e)
	}
	cancel()
	p.Close()
	read, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	_, o, e := s.ReadOwnershipMetadata(read, m.CheckpointID, pin)
	if e != nil || o.Phase != "resume_claimed" {
		t.Fatal("cancel mutated or leaked lock", e)
	}
}
