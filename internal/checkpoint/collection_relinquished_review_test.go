package checkpoint

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func interruptedRelinquishedReview(t *testing.T) (*Store, string, Manifest, RelinquishedCollectionAuthority) {
	t.Helper()
	s, root, m, a := releaseFixture(t)
	stop := errors.New("stop after durable intent")
	_, err := s.collectRelinquished(t.Context(), m.CheckpointID, a, func(stage string) error {
		if stage == "intent-durable" {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
	return s, root, m, a
}

func refuseRelinquishedReview(t *testing.T, s *Store, root string, m Manifest, a RelinquishedCollectionAuthority) {
	t.Helper()
	before := storeTree(t, root)
	got, err := s.CollectRelinquished(t.Context(), m.CheckpointID, a)
	if err == nil || !reflect.DeepEqual(got, RelinquishedCollectionReceipt{}) {
		t.Fatal("unexpected collection receipt", err)
	}
	if !equalTrees(before, storeTree(t, root)) {
		t.Fatal("refusal changed tree")
	}
}

func TestRelinquishedReviewDirectoryGroup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	s, root, m, a := interruptedRelinquishedReview(t)
	if err := os.Chown(filepath.Join(root, m.CheckpointID), os.Geteuid(), os.Getegid()+1); err != nil {
		t.Fatal(err)
	}
	refuseRelinquishedReview(t, s, root, m, a)
}

// The workspace lock serializes cooperating writers. Inject a namespace
// substitution at each destructive boundary to catch stale descriptor use.
func TestRelinquishedReviewDirectoryReplacement(t *testing.T) {
	stages := []string{"before-rmdir", "directory-absent"}
	for _, name := range collectionNames {
		stages = append(stages, "before-unlink-"+name)
	}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			s, root, m, a := releaseFixture(t)
			dir := filepath.Join(root, m.CheckpointID)
			var before []treeEntry
			got, err := s.collectRelinquished(t.Context(), m.CheckpointID, a, func(at string) error {
				if stage != at {
					return nil
				}
				if at != "directory-absent" {
					if err := os.Rename(dir, dir+".original"); err != nil {
						return err
					}
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					return err
				}
				before = storeTree(t, root)
				return nil
			})
			if before == nil || err == nil || !reflect.DeepEqual(got, RelinquishedCollectionReceipt{}) {
				t.Fatal("collection accepted replacement", err)
			}
			if !equalTrees(before, storeTree(t, root)) {
				t.Fatal("collection changed namespace after substitution")
			}
			refuseRelinquishedReview(t, s, root, m, a)
		})
	}
}

func TestRelinquishedReviewCorruption(t *testing.T) {
	for _, k := range damageKinds() {
		switch k.name {
		case "flip-memory", "flip-root", "flip-data", "flip-manifest", "replace-state-inode", "hardlink-memory", "delete-provenance", "extra-entry":
		default:
			continue
		}
		t.Run(k.name, func(t *testing.T) {
			s, root, m, a := interruptedRelinquishedReview(t)
			k.inject(t, root, m)
			refuseRelinquishedReview(t, s, root, m, a)
		})
	}
}

func TestRelinquishedReviewFenceReplay(t *testing.T) {
	s, root, m, a := interruptedRelinquishedReview(t)
	other := a
	other.SourceFenceSHA256 = strings.Repeat("a", 64)
	rewrite := func(suffix string, v any) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(root, m.CheckpointID+suffix), append(raw, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const intent = ".collection-intent.json"
	raw, err := os.ReadFile(filepath.Join(root, m.CheckpointID+intent))
	if err != nil {
		t.Fatal(err)
	}
	var in relinquishedCollectionIntent
	if err = decodeCollectionJSON(raw, &in); err != nil {
		t.Fatal(err)
	}
	in.Authority = other
	rewrite(intent, in)
	refuseRelinquishedReview(t, s, root, m, a)
	in.Authority = a
	rewrite(intent, in)
	receipt, err := s.CollectRelinquished(t.Context(), m.CheckpointID, a)
	if err != nil {
		t.Fatal(err)
	}
	// The alternate fence is syntactically valid, but disagrees with the
	// immutable intent. Neither the old nor the alternate call may succeed.
	receipt.Authority = other
	rewrite(".collected.json", receipt)
	refuseRelinquishedReview(t, s, root, m, a)
	refuseRelinquishedReview(t, s, root, m, other)
}
