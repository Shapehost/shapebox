//go:build linux

package checkpoint

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// CKP-110: the strict store paths bind a present provenance record to the
// exact directory and object identities they read. A legacy checkpoint (no
// record) keeps the content-only path and is never backfilled.

func publishedSourceExited(t *testing.T) (*Store, string, Manifest) {
	t.Helper()
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, m.SHA256(), sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	return s, root, m
}

func TestStrictVerifyRefusesProvenanceMismatchAsRecoveryRequired(t *testing.T) {
	for _, k := range damageKinds() {
		switch k.name {
		case "replace-state-inode", "replace-root-inode", "replace-memory-inode", "replace-manifest-inode", "replace-directory", "corrupt-provenance", "corrupt-provenance-and-replace-state":
		default:
			continue
		}
		t.Run(k.name, func(t *testing.T) {
			s, root, m := publishedSourceExited(t)
			k.inject(t, root, m)
			if _, e := s.Verify(context.Background(), m.CheckpointID, m.SHA256()); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("Verify: %v, want ErrRecoveryRequired", e)
			}
		})
	}
}

func TestStrictVerifyRefusesDirectoryGroupChange(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	s, root, m := publishedSourceExited(t)
	if e := os.Chown(filepath.Join(root, m.CheckpointID), os.Geteuid(), os.Getegid()+1); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	if _, e := s.Verify(ctx, m.CheckpointID, m.SHA256()); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("Verify: %v, want ErrRecoveryRequired", e)
	}
	if _, _, e := s.ClaimResume(ctx, m.CheckpointID, m.SHA256(), resumeIdentity(m), m.Compatibility); e == nil {
		t.Fatal("ClaimResume accepted a directory group change")
	}
}

// Legacy: no provenance record. Every strict path keeps accepting intact
// bytes and none of them writes a record.
func TestStrictPathsKeepLegacyWithoutProvenance(t *testing.T) {
	s, root, m := publishedSourceExited(t)
	ctx := context.Background()
	pin := m.SHA256()
	record := objectPath(root, m, ProvenanceObjectName)
	if e := os.Remove(record); e != nil {
		t.Fatal(e)
	}
	absent := func(step string) {
		t.Helper()
		if _, e := os.Lstat(record); !os.IsNotExist(e) {
			t.Fatalf("%s backfilled provenance: %v", step, e)
		}
	}
	if _, e := s.Verify(ctx, m.CheckpointID, pin); e != nil {
		t.Fatal("Verify", e)
	}
	absent("Verify")
	owner, fresh, e := s.ClaimResume(ctx, m.CheckpointID, pin, resumeIdentity(m), m.Compatibility)
	if e != nil || !fresh {
		t.Fatal("ClaimResume", e)
	}
	absent("ClaimResume")
	p, e := s.PrepareUnlaunchedRetirement(ctx, m, owner)
	if e != nil {
		t.Fatal("PrepareUnlaunchedRetirement", e)
	}
	p.Close()
	absent("PrepareUnlaunchedRetirement")
	// Publish replay over an intact legacy directory stays idempotent.
	blocked := forbiddenReader{t}
	if _, e := s.Publish(ctx, m, Sources{blocked, blocked, blocked, blocked}); e != nil {
		t.Fatal("Publish replay", e)
	}
	absent("Publish")
}

// A substitution after a fresh claim is refused by the prepared unlaunched
// retirement, which holds its own descriptors instead of calling Verify.
func TestPreparedRetirementRefusesProvenanceMismatch(t *testing.T) {
	for _, k := range damageKinds() {
		switch k.name {
		case "replace-state-inode", "replace-manifest-inode", "replace-directory", "corrupt-provenance":
		default:
			continue
		}
		t.Run(k.name, func(t *testing.T) {
			s, root, m := publishedSourceExited(t)
			ctx := context.Background()
			owner, fresh, e := s.ClaimResume(ctx, m.CheckpointID, m.SHA256(), resumeIdentity(m), m.Compatibility)
			if e != nil || !fresh {
				t.Fatal("ClaimResume", e)
			}
			k.inject(t, root, m)
			before := storeTree(t, root)
			p, e := s.PrepareUnlaunchedRetirement(ctx, m, owner)
			if e == nil {
				p.Close()
				t.Fatal("PrepareUnlaunchedRetirement accepted a provenance mismatch")
			}
			if !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("PrepareUnlaunchedRetirement: %v, want ErrRecoveryRequired", e)
			}
			if after := storeTree(t, root); !equalTrees(before, after) {
				t.Fatal("refusal changed the store")
			}
		})
	}
}

// Publish replay over a substituted directory is refused, not adopted.
func TestPublishReplayRefusesProvenanceMismatch(t *testing.T) {
	s, root, m := publishedSourceExited(t)
	replaceInode(DataFileName)(t, root, m)
	before := storeTree(t, root)
	blocked := forbiddenReader{t}
	if _, e := s.Publish(context.Background(), m, Sources{blocked, blocked, blocked, blocked}); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("Publish replay: %v, want ErrRecoveryRequired", e)
	}
	if after := storeTree(t, root); !equalTrees(before, after) {
		t.Fatal("refused replay changed the store")
	}
}

// Same uid, other group, on the directory or one object: only the provenance
// identity notices it, on the prepared retirement's own descriptors too.
func TestPreparedRetirementRefusesGroupChange(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	for _, name := range []string{"directory", StateFileName, manifestFileName} {
		t.Run(name, func(t *testing.T) {
			s, root, m := publishedSourceExited(t)
			ctx := context.Background()
			owner, fresh, e := s.ClaimResume(ctx, m.CheckpointID, m.SHA256(), resumeIdentity(m), m.Compatibility)
			if e != nil || !fresh {
				t.Fatal("ClaimResume", e)
			}
			path := filepath.Join(root, m.CheckpointID)
			if name != "directory" {
				path = objectPath(root, m, name)
			}
			if e := os.Chown(path, os.Geteuid(), os.Getegid()+1); e != nil {
				t.Fatal(e)
			}
			before := storeTree(t, root)
			p, e := s.PrepareUnlaunchedRetirement(ctx, m, owner)
			if e == nil {
				p.Close()
				t.Fatal("PrepareUnlaunchedRetirement accepted a group change")
			}
			if !errors.Is(e, ErrRecoveryRequired) {
				t.Fatalf("PrepareUnlaunchedRetirement: %v, want ErrRecoveryRequired", e)
			}
			if after := storeTree(t, root); !equalTrees(before, after) {
				t.Fatal("refusal changed the store")
			}
		})
	}
}
