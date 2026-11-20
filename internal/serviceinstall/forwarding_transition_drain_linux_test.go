//go:build linux

package serviceinstall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestDrainDispatchesTransitionCleanup: an owner with transition cleanup
// records is judged only by the transition verifier, which refuses records
// that are not a completed cleanup; an owner with both an ordinary and a
// transition cleanup refuses; transition directories without a resolved
// history still refuse as unresolved.
func TestDrainDispatchesTransitionCleanup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root required for protected workspace paths")
	}
	mk := func(t *testing.T, dirs ...string) string {
		root, err := os.MkdirTemp("/run", "agents-cloud-transition-drain-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(root) })
		ws := filepath.Join(root, "workspace")
		for _, d := range append([]string{"", "persistent-checkpoints"}, dirs...) {
			if err := os.MkdirAll(filepath.Join(ws, d), 0700); err != nil {
				t.Fatal(err)
			}
		}
		return ws
	}
	for name, dirs := range map[string][]string{
		"transition cleanup without completion":    {"checkpoint-transition-deletions"},
		"ordinary and transition cleanup together": {"checkpoint-transition-deletions", "ordinary-resume-cleanups"},
		"transition records, no cleanup":           {"checkpoint-transition-retirements"},
	} {
		t.Run(name, func(t *testing.T) {
			ws := mk(t, dirs...)
			err := drainedWorkspace(context.Background(), ws)
			if err == nil {
				t.Fatal("drain accepted unresolved transition records")
			}
			if name != "transition cleanup without completion" && !errors.Is(err, errCheckpointHistoryUnresolved) {
				t.Fatalf("not an unresolved history: %v", err)
			}
		})
	}
}
