package checkpoint

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A collector replay already has an inode plan and skips initial payload
// verification. A conflicting export record must still stop the first unlink.
func TestExportHoldInterruptedCollection(t *testing.T) {
	ctx := t.Context()
	stop := errors.New("stop after durable intent")
	interrupt := func(stage string) error {
		if stage == "intent-durable" {
			return stop
		}
		return nil
	}
	for _, kind := range []string{"generic", "ordinary-terminal", "transition"} {
		t.Run(kind, func(t *testing.T) {
			var s *Store
			var root string
			var m Manifest
			var err error
			var retry func() error
			switch kind {
			case "generic":
				s, root, m = collectFixture(t)
				_, err = s.collect(ctx, m.CheckpointID, m.SHA256(), interrupt)
				retry = func() error {
					_, err := s.Collect(ctx, m.CheckpointID, m.SHA256())
					return err
				}
			case "ordinary-terminal":
				var a OrdinaryTerminalCollectionAuthority
				s, root, m, a = ordinaryTerminalCollectionFixture(t)
				_, err = s.collectOrdinaryTerminal(ctx, m.CheckpointID, m.SHA256(), a, interrupt)
				retry = func() error {
					_, err := s.CollectOrdinaryTerminal(ctx, m.CheckpointID, m.SHA256(), a)
					return err
				}
			case "transition":
				var o TransitionOwnership
				s, root, m, o = transitionCollectionFixture(t, "running-exit")
				_, err = s.collectTransition(ctx, m.CheckpointID, m.SHA256(), o.SHA256(), interrupt)
				retry = func() error {
					_, err := s.CollectTransition(ctx, m.CheckpointID, m.SHA256(), o.SHA256())
					return err
				}
			}
			if !errors.Is(err, stop) {
				t.Fatal("collector did not stop at intent", err)
			}
			// Begin cannot create a hold after retirement or claim. Inject
			// and remove only this inconsistent fixture record directly.
			h := ExportHold{m.CheckpointID, m.SHA256(), strings.Repeat("3", 32), strings.Repeat("4", 64)}
			if err := s.withOwned(ctx, func(fd int) error {
				p, ok, err := readProvenance(fd, h.CheckpointID, h.ManifestSHA256)
				if err != nil || !ok {
					return ErrRecoveryRequired
				}
				return writeCollectionJSON(fd, exportName(h.CheckpointID), exportRecord{1, h, provenanceHash(p)})
			}); err != nil {
				t.Fatal(err)
			}
			before := storeTree(t, root)
			if err := retry(); !errors.Is(err, ErrBusy) {
				t.Fatal("expected held collection refusal", err)
			}
			if !equalTrees(before, storeTree(t, root)) {
				t.Fatal("collection changed the held store")
			}
			if err := os.Remove(filepath.Join(root, exportName(h.CheckpointID))); err != nil {
				t.Fatal(err)
			}
			if err := retry(); err != nil {
				t.Fatal("exact collection retry", err)
			}
			if _, err := os.Lstat(filepath.Join(root, h.CheckpointID)); !os.IsNotExist(err) {
				t.Fatal("collection left payload", err)
			}
		})
	}
}
