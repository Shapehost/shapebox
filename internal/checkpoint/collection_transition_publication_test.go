package checkpoint

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A transition collection writes its own receipt shape under
// "<id>.collected.json" and keeps the publication provenance record. Reading
// the retained publication metadata of a checkpoint the store published (so it
// has a record) and a transition collection removed must report it published
// and collected, not refuse it as an unreadable ordinary receipt.
func TestPublicationMetadataAfterTransitionCollection(t *testing.T) {
	for _, kind := range []string{"running-exit", "unobserved-exit", "never-launched"} {
		t.Run(kind, func(t *testing.T) {
			s, _, m, o := transitionCollectionFixture(t, kind)
			ctx := context.Background()
			pin := m.SHA256()
			if found, e := s.ReadPublicationMetadata(ctx, m.CheckpointID, pin); e != nil || !found {
				t.Fatal("before collection", found, e)
			}
			if _, e := s.CollectTransition(ctx, m.CheckpointID, pin, o.SHA256()); e != nil {
				t.Fatal(e)
			}
			if found, e := s.ReadPublicationMetadata(ctx, m.CheckpointID, pin); e != nil || !found {
				t.Fatal("after transition collection", found, e)
			}
		})
	}
}

// The transition fallback accepts only a valid transition receipt: a published
// checkpoint whose collection record is damaged stays refused.
func TestPublicationMetadataRefusesDamagedCollectionRecord(t *testing.T) {
	for _, name := range []string{".collected.json", ".collection-intent.json"} {
		t.Run(name, func(t *testing.T) {
			s, root, m, _ := transitionCollectionFixture(t, "unobserved-exit")
			if e := os.WriteFile(filepath.Join(root, m.CheckpointID+name), []byte("{}\n"), 0600); e != nil {
				t.Fatal(e)
			}
			if found, e := s.ReadPublicationMetadata(context.Background(), m.CheckpointID, m.SHA256()); e == nil {
				t.Fatal("damaged collection record accepted", found)
			}
		})
	}
}
