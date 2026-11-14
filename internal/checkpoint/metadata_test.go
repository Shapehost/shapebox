package checkpoint

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMetadataKeepsConsumedClaimWithoutArtifactReadiness(t *testing.T) {
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, err := s.Publish(ctx, m, src); err != nil {
		t.Fatal(err)
	}
	got, o, err := s.ReadOwnershipMetadata(ctx, m.CheckpointID, pin)
	if err != nil || got != m || o.Phase != "committed" {
		t.Fatal("missing initial metadata", err)
	}
	if _, err = s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); err != nil {
		t.Fatal(err)
	}
	identity := resumeIdentity(m)
	if _, fresh, err := s.ClaimResume(ctx, m.CheckpointID, pin, identity, m.Compatibility); err != nil || !fresh {
		t.Fatal("claim", err)
	}
	// This is the crash boundary before a separate executor launch-intent exists.
	// Corrupt/remove payloads: accounting must retain the already consumed claim.
	if err = os.WriteFile(filepath.Join(root, m.CheckpointID, StateFileName), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(root, m.CheckpointID, MemoryFileName)); err != nil {
		t.Fatal(err)
	}
	got, o, err = s.ReadOwnershipMetadata(ctx, m.CheckpointID, pin)
	if err != nil || got != m || o.Phase != "resume_claimed" || o.Resume == nil || *o.Resume != identity {
		t.Fatal("claim lost with payloads", o, err)
	}
	if _, err = s.Verify(ctx, m.CheckpointID, pin); err == nil {
		t.Fatal("metadata result became artifact readiness")
	}
	if _, fresh, err := s.ClaimResume(ctx, m.CheckpointID, pin, identity, m.Compatibility); err == nil || fresh {
		t.Fatal("corrupt checkpoint authorized restore")
	}
	if _, _, err = s.ReadOwnershipMetadata(ctx, m.CheckpointID, strings.Repeat("0", 64)); err == nil {
		t.Fatal("foreign pin accepted")
	}
}

func TestMetadataRejectsUnknownOrChangedJournal(t *testing.T) {
	for _, kind := range []string{"extra_file", "changed_manifest", "changed_owner", "linked_manifest", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			s, root, m, src := storeFixture(t)
			ctx := context.Background()
			pin := m.SHA256()
			if _, err := s.Publish(ctx, m, src); err != nil {
				t.Fatal(err)
			}
			if _, err := s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "extra_file":
				if err := os.WriteFile(filepath.Join(root, m.CheckpointID, "unknown"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			case "changed_manifest":
				if err := os.WriteFile(filepath.Join(root, m.CheckpointID, manifestFileName), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "changed_owner":
				if err := os.WriteFile(filepath.Join(root, m.CheckpointID+".ownership.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "linked_manifest":
				if err := os.Link(filepath.Join(root, m.CheckpointID, manifestFileName), filepath.Join(root, "alias")); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, _, err := s.ReadOwnershipMetadata(ctx, m.CheckpointID, pin); err == nil {
				t.Fatal("unsafe metadata accepted")
			}
		})
	}
}
