//go:build linux

package checkpoint

import (
	"context"
	"errors"
	"os"
	"testing"
)

// CKP-110 follow-up (owner decision 2026-12-04): deleting the provenance
// record of a new checkpoint must not make it pass as legacy. Every strict
// path refuses a checkpoint without a record with ErrRecoveryRequired, writes
// nothing and never backfills the record.

// deleteProvenance removes the record and returns a check that a refusal left
// the store exactly as it was, with no record written back.
func deleteProvenance(t *testing.T, root string, m Manifest) func(string, error) {
	t.Helper()
	record := objectPath(root, m, ProvenanceObjectName)
	if e := os.Remove(record); e != nil {
		t.Fatal(e)
	}
	before := storeTree(t, root)
	return func(step string, e error) {
		t.Helper()
		if !errors.Is(e, ErrRecoveryRequired) {
			t.Fatalf("%s: %v, want ErrRecoveryRequired", step, e)
		}
		if _, e := os.Lstat(record); !os.IsNotExist(e) {
			t.Fatalf("%s backfilled provenance: %v", step, e)
		}
		if after := storeTree(t, root); !equalTrees(before, after) {
			t.Fatalf("%s: refusal changed the store:\nbefore %v\nafter  %v", step, before, after)
		}
	}
}

func TestStrictPathsRefuseMissingProvenance(t *testing.T) {
	s, root, m := publishedSourceExited(t)
	ctx := context.Background()
	pin := m.SHA256()
	refused := deleteProvenance(t, root, m)
	_, e := s.Verify(ctx, m.CheckpointID, pin)
	refused("Verify", e)
	_, e = s.Ownership(ctx, m.CheckpointID, pin)
	refused("Ownership", e)
	_, _, e = s.ClaimResume(ctx, m.CheckpointID, pin, resumeIdentity(m), m.Compatibility)
	refused("ClaimResume", e)
	// source_exited is retirable: only the missing record refuses it.
	_, e = s.Retire(ctx, m.CheckpointID, pin)
	refused("Retire", e)
	blocked := forbiddenReader{t}
	_, e = s.Publish(ctx, m, Sources{blocked, blocked, blocked, blocked})
	refused("Publish replay", e)
	trace, e := s.PublicationTrace(ctx, m.CheckpointID)
	if e != nil || trace.Verified || trace.Provenance || !trace.Directory {
		t.Fatalf("PublicationTrace %+v %v: a checkpoint without a record is not verified", trace, e)
	}
}

func TestCollectRefusesMissingProvenance(t *testing.T) {
	s, root, m := publishedSourceExited(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.Retire(ctx, m.CheckpointID, pin); e != nil {
		t.Fatal(e)
	}
	refused := deleteProvenance(t, root, m)
	_, e := s.Collect(ctx, m.CheckpointID, pin)
	refused("Collect", e)
}

func TestResumeLifecycleRefusesMissingProvenance(t *testing.T) {
	s, root, m := publishedSourceExited(t)
	ctx := context.Background()
	pin := m.SHA256()
	owner, fresh, e := s.ClaimResume(ctx, m.CheckpointID, pin, resumeIdentity(m), m.Compatibility)
	if e != nil || !fresh {
		t.Fatal("ClaimResume", e)
	}
	refused := deleteProvenance(t, root, m)
	_, _, e = s.ClaimResume(ctx, m.CheckpointID, pin, resumeIdentity(m), m.Compatibility)
	refused("ClaimResume replay", e)
	p, e := s.PrepareUnlaunchedRetirement(ctx, m, owner)
	if e == nil {
		p.Close()
	}
	refused("PrepareUnlaunchedRetirement", e)
}

func TestDisposedRetirementRefusesMissingProvenance(t *testing.T) {
	s, root, m, refs := disposedOwnershipFixture(t)
	ctx := context.Background()
	refused := deleteProvenance(t, root, m)
	_, e := s.RetireAfterResumeDisposals(ctx, m.CheckpointID, m.SHA256(), refs)
	refused("RetireAfterResumeDisposals", e)
}

func TestOrdinaryTerminalCollectionRefusesMissingProvenance(t *testing.T) {
	s, root, m, a := ordinaryTerminalCollectionFixture(t)
	refused := deleteProvenance(t, root, m)
	_, e := s.CollectOrdinaryTerminal(context.Background(), m.CheckpointID, m.SHA256(), a)
	refused("CollectOrdinaryTerminal", e)
}

func TestTransitionPathsRefuseMissingProvenance(t *testing.T) {
	t.Run("claim", func(t *testing.T) {
		s, root, m, p, r := transitionClaimFixture(t)
		refused := deleteProvenance(t, root, m)
		_, _, e := s.ClaimTransitionResume(context.Background(), m.CheckpointID, m.SHA256(), p, r, m.Compatibility)
		refused("ClaimTransitionResume", e)
	})
	t.Run("lifecycle", func(t *testing.T) {
		s, root, m, o, refs := transitionLifecycleFixture(t)
		ctx := context.Background()
		pin := m.SHA256()
		refused := deleteProvenance(t, root, m)
		_, _, e := s.LookupTransitionOwnership(ctx, m.CheckpointID, pin)
		refused("LookupTransitionOwnership", e)
		_, _, e = s.ClaimTransitionResume(ctx, m.CheckpointID, pin, o.Transition, o.Resume, m.Compatibility)
		refused("ClaimTransitionResume replay", e)
		_, e = s.RecordTransitionRunning(ctx, m.CheckpointID, pin, o.Resume, transitionRuntime(m, o))
		refused("RecordTransitionRunning", e)
		_, e = s.RecordTransitionUnlaunchedRetirement(ctx, m.CheckpointID, pin, o.Resume, transitionUnlaunched(m, o))
		refused("RecordTransitionUnlaunchedRetirement", e)
		_, e = s.RetireTransition(ctx, m.CheckpointID, pin, o.Resume, refs, nil)
		refused("RetireTransition", e)
	})
	t.Run("collect", func(t *testing.T) {
		s, root, m, o := transitionCollectionFixture(t, "unobserved-exit")
		refused := deleteProvenance(t, root, m)
		_, e := s.CollectTransition(context.Background(), m.CheckpointID, m.SHA256(), o.SHA256())
		refused("CollectTransition", e)
	})
}
