//go:build linux

package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Real verifier integration: checkpoint naming alone must never authorize a
// forwarding rollback, including empty, partially published, or forged history.
func TestForwardingDrainCheckpointHistoryCannotBeSkippedByName(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	for _, family := range []string{"persistent-checkpoints", "checkpoint-artifacts", "checkpoint-captures", "checkpoint-deletions", "checkpoint-cleanup-files", "checkpoint-network", "checkpoint-collections"} {
		for _, mode := range []string{"empty", "partial", "symlink", "payload", "foreign_completion"} {
			t.Run(family+"/"+mode, func(t *testing.T) {
				root, e := os.MkdirTemp("/run", "agents-cloud-checkpoint-drain-")
				if e != nil {
					t.Fatal(e)
				}
				defer os.RemoveAll(root)
				owner := filepath.Join(root, "fleet", strings.Repeat("a", 32))
				if e = os.MkdirAll(owner, 0700); e != nil {
					t.Fatal(e)
				}
				path := filepath.Join(owner, family)
				if mode == "symlink" {
					if e = os.Symlink(root, path); e != nil {
						t.Fatal(e)
					}
				} else {
					if e = os.Mkdir(path, 0700); e != nil {
						t.Fatal(e)
					}
					if mode == "partial" {
						if e = os.WriteFile(filepath.Join(path, strings.Repeat("b", 32)+".intent.json"), []byte(`{"version":1}`), 0600); e != nil {
							t.Fatal(e)
						}
					}
					if mode == "foreign_completion" {
						// A complete-looking typed result without authenticated
						// owner lineage cannot authorize skipping this directory.
						if e = os.WriteFile(filepath.Join(path, strings.Repeat("b", 32)+".completed.json"), []byte(`{"version":1,"artifacts_removed":true,"backing_removed":true}`), 0600); e != nil {
							t.Fatal(e)
						}
					}
					if mode == "payload" {
						if e = os.WriteFile(filepath.Join(path, "memory.bin"), []byte("retained"), 0600); e != nil {
							t.Fatal(e)
						}
					}
				}
				if e = drainedWorkspace(context.Background(), root); e == nil {
					t.Fatal("unproven checkpoint history accepted")
				}
			})
		}
	}
}
