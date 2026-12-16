package checkpoint

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// A published receipt must survive an inconsistent namespace for diagnosis.
// Neither the original call nor a retry may confirm it while the payload exists.
func checkReceiptReappearance[R interface{ Valid() bool }](t *testing.T, root, id, suffix, stage, replayLabel string, collect func(func(string) error) (R, error)) {
	t.Helper()
	path := filepath.Join(root, id+suffix)
	dir := filepath.Join(root, id)
	var evidence []byte
	interfere := func(at string) error {
		if at != stage {
			return nil
		}
		var err error
		evidence, err = os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.Mkdir(dir, 0700)
	}
	if stage == "replay" {
		if r, err := collect(nil); err != nil || !r.Valid() {
			t.Fatal("initial collection", err)
		}
		durableHook = func(op durableOp) error {
			if op.Kind == "dirfsync" && op.Label == replayLabel && op.Done && op.Err == nil {
				return interfere("replay")
			}
			return nil
		}
	} else if suffix == ".collected.json" {
		faultBoundary = func(at string) {
			if err := interfere(at); err != nil {
				t.Fatal(err)
			}
		}
	}
	defer func() { faultBoundary = nil; durableHook = nil }()
	got, err := collect(interfere)
	faultBoundary = nil
	durableHook = nil
	var zero R
	if len(evidence) == 0 || !errors.Is(err, ErrRecoveryRequired) || !reflect.DeepEqual(got, zero) {
		t.Fatal("expected empty receipt and refusal after reappearance", err)
	}
	before := storeTree(t, root)
	got, err = collect(nil)
	if !errors.Is(err, ErrRecoveryRequired) || !reflect.DeepEqual(got, zero) || !equalTrees(before, storeTree(t, root)) {
		t.Fatal("retry accepted or changed the store", err)
	}
	if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, evidence) {
		t.Fatal("published receipt changed", err)
	}
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		t.Fatal("lost replacement", err)
	}
}

func TestCollectionReceiptReappearance(t *testing.T) {
	for _, stage := range []string{"publish-receipt-renamed", "publish-receipt-directory-synced", "replay"} {
		t.Run("ordinary/"+stage, func(t *testing.T) {
			s, root, m, a := ordinaryTerminalCollectionFixture(t)
			checkReceiptReappearance(t, root, m.CheckpointID, ".ordinary-collected.json", stage, "ordinary-collect-replay-root", func(hook func(string) error) (OrdinaryTerminalCollectionReceipt, error) {
				return s.collectOrdinaryTerminal(t.Context(), m.CheckpointID, m.SHA256(), a, hook)
			})
		})
	}
	for _, stage := range []string{"metadata-linked", "metadata-temp-unlinked", "replay"} {
		t.Run("transition/"+stage, func(t *testing.T) {
			s, root, m, o := transitionCollectionFixture(t, "running-exit")
			boundary := stage
			if stage != "replay" {
				boundary += ":" + m.CheckpointID + ".collected.json"
			}
			checkReceiptReappearance(t, root, m.CheckpointID, ".collected.json", boundary, "transition-collect-replay-root", func(_ func(string) error) (TransitionCollectionReceipt, error) {
				return s.CollectTransition(t.Context(), m.CheckpointID, m.SHA256(), o.SHA256())
			})
		})
	}
	t.Run("generic/replay", func(t *testing.T) {
		s, root, m := collectFixture(t)
		checkReceiptReappearance(t, root, m.CheckpointID, ".collected.json", "replay", "collect-replay-root", func(_ func(string) error) (CollectionReceipt, error) {
			return s.Collect(t.Context(), m.CheckpointID, m.SHA256())
		})
	})
	t.Run("relinquished/replay", func(t *testing.T) {
		s, root, m, a := releaseFixture(t)
		checkReceiptReappearance(t, root, m.CheckpointID, ".collected.json", "replay", "collect-replay-root", func(_ func(string) error) (RelinquishedCollectionReceipt, error) {
			return s.CollectRelinquished(t.Context(), m.CheckpointID, a)
		})
	})
}
