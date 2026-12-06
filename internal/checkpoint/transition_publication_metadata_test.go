package checkpoint

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CKP-114: a published checkpoint that CollectTransition removed keeps its
// publication record beside the typed v3 receipt. The ordinary publication
// reader refuses that receipt and stays closed; the typed reader accepts
// exactly a transition-collected pin bound to its owner.
func TestTransitionPublicationMetadataAfterTransitionCollection(t *testing.T) {
	for _, kind := range []string{"running-exit", "unobserved-exit", "never-launched"} {
		t.Run(kind, func(t *testing.T) {
			s, root, m, o := transitionCollectionFixture(t, kind)
			ctx := context.Background()
			id, pin := m.CheckpointID, m.SHA256()
			if _, e := os.Lstat(filepath.Join(root, id+".provenance.json")); e != nil {
				t.Fatal("fixture is not published", e)
			}
			// Retired, not yet collected: the payload is still there.
			if found, e := s.ReadTransitionPublicationMetadata(ctx, id, pin, o.SHA256()); found || !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("typed reader accepted an uncollected pin", found, e)
			}
			if _, e := s.CollectTransition(ctx, id, pin, o.SHA256()); e != nil {
				t.Fatal(e)
			}
			found, e := s.ReadTransitionPublicationMetadata(ctx, id, pin, o.SHA256())
			if e != nil || !found {
				t.Fatal("typed reader refused a published transition-collected pin", found, e)
			}
			// The ordinary reader is not loosened: it never reads a v3 receipt.
			if _, e = s.ReadPublicationMetadata(ctx, id, pin); !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("ordinary publication reader accepted a typed receipt", e)
			}
			if found, e = s.ReadTransitionPublicationMetadata(ctx, id, pin, strings.Repeat("f", 64)); found || !errors.Is(e, ErrRecoveryRequired) {
				t.Fatal("typed reader accepted another owner", found, e)
			}
			if found, e = s.ReadTransitionPublicationMetadata(ctx, id, pin, "owner"); found || !errors.Is(e, ErrInvalid) {
				t.Fatal("typed reader accepted a malformed owner hash", found, e)
			}
			other := m
			other.CheckpointID = strings.Repeat("e", 32)
			if found, e = s.ReadTransitionPublicationMetadata(ctx, id, other.SHA256(), o.SHA256()); found || e == nil {
				t.Fatal("typed reader accepted another pin", found, e)
			}
			change := func(name, path string, apply func([]byte) []byte) {
				t.Helper()
				original, e := os.ReadFile(path)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(path, apply(original), 0600); e != nil {
					t.Fatal(e)
				}
				if found, e := s.ReadTransitionPublicationMetadata(ctx, id, pin, o.SHA256()); found || e == nil {
					t.Fatal("typed reader accepted", name, found)
				}
				if e = os.WriteFile(path, original, 0600); e != nil {
					t.Fatal(e)
				}
				if found, e := s.ReadTransitionPublicationMetadata(ctx, id, pin, o.SHA256()); !found || e != nil {
					t.Fatal("restored", name, found, e)
				}
			}
			noncanonical := func(b []byte) []byte { return append(append([]byte(nil), b[:len(b)-1]...), ' ', '\n') }
			change("a non-canonical publication record", filepath.Join(root, id+".provenance.json"), noncanonical)
			change("a non-canonical typed receipt", filepath.Join(root, id+".collected.json"), noncanonical)
			change("a non-canonical typed owner record", filepath.Join(root, id+".ownership.json"), noncanonical)
			// A payload directory back under the collected pin's name.
			if e = os.Mkdir(filepath.Join(root, id), 0700); e != nil {
				t.Fatal(e)
			}
			if found, e = s.ReadTransitionPublicationMetadata(ctx, id, pin, o.SHA256()); found || e == nil {
				t.Fatal("typed reader accepted a payload directory beside the receipt", found)
			}
			if e = os.Remove(filepath.Join(root, id)); e != nil {
				t.Fatal(e)
			}
			// No publication record: legacy, reported false, never backfilled.
			record := filepath.Join(root, id+".provenance.json")
			raw, e := os.ReadFile(record)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.Remove(record); e != nil {
				t.Fatal(e)
			}
			if found, e = s.ReadTransitionPublicationMetadata(ctx, id, pin, o.SHA256()); found || e != nil {
				t.Fatal("unpublished collected pin", found, e)
			}
			if _, e = os.Lstat(record); !os.IsNotExist(e) {
				t.Fatal("publication record backfilled", e)
			}
			if e = os.WriteFile(record, raw, 0600); e != nil {
				t.Fatal(e)
			}
		})
	}
}

// The typed reader never accepts an ordinary collection: an ordinarily
// collected published pin has no v3 receipt.
func TestTransitionPublicationMetadataRefusesOrdinaryCollection(t *testing.T) {
	s, _, m := collectFixture(t)
	ctx := context.Background()
	if _, e := s.Collect(ctx, m.CheckpointID, m.SHA256()); e != nil {
		t.Fatal(e)
	}
	if found, e := s.ReadPublicationMetadata(ctx, m.CheckpointID, m.SHA256()); e != nil || !found {
		t.Fatal("ordinary reader", found, e)
	}
	if found, e := s.ReadTransitionPublicationMetadata(ctx, m.CheckpointID, m.SHA256(), strings.Repeat("a", 64)); found || !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("typed reader accepted an ordinary collection", found, e)
	}
}
