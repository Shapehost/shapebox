package checkpoint

import (
	"context"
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
