//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"

	"github.com/shapehost/shapebox/internal/hostruntime"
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
	for _, family := range []string{"ordinary-resume-cleanups", "persistent-checkpoints", "checkpoint-artifacts", "checkpoint-captures", "checkpoint-deletions", "checkpoint-cleanup-files", "checkpoint-network", "checkpoint-collections"} {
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

// Called by the protected hostruntime fixture before its inode-bound evidence is
// removed. This exercises the installed teardown consumer without copying state.
func TestOrdinaryCleanupDrainFixture(t *testing.T) {
	workspace := os.Getenv("AGENTS_CLOUD_DRAIN_FIXTURE_WORKSPACE")
	if workspace == "" {
		t.Skip("requires protected hostruntime fixture")
	}
	if !filepath.IsAbs(workspace) || filepath.Base(filepath.Dir(workspace)) != "fleet" {
		t.Fatal("invalid fixture workspace")
	}
	root := filepath.Dir(filepath.Dir(workspace))
	if err := drainedWorkspace(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	history, err := hostruntime.VerifyOrdinaryCleanedCheckpointHistory(context.Background(), workspace)
	if err != nil {
		t.Fatal(err)
	}
	for id, recovered := range history.RecoveredLaunched {
		path := filepath.Join(filepath.Dir(workspace), id+".json")
		writeRoute := func(hash string) {
			b, err := json.Marshal(map[string]string{"owner": history.DiskOwnerOperationID, "operation_id": id, "command_sha256": hash})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("fixture route already exists", err)
		}
		writeRoute(recovered.Command.Resume.SHA256())
		if err := drainedWorkspace(context.Background(), root); err != nil {
			t.Fatal("recovered launched route", err)
		}
		writeRoute(strings.Repeat("0", 64))
		if err := drainedWorkspace(context.Background(), root); err == nil {
			t.Fatal("changed route hash accepted")
		}
		writeRoute(recovered.Command.Resume.SHA256())
		// A terminally recovered launch is never accepted as persistent start history.
		intent := filepath.Join(workspace, "persistent", id+".intent.json")
		if _, err := os.Lstat(intent); !os.IsNotExist(err) {
			t.Fatal("fixture intent already exists", err)
		}
		if err := os.WriteFile(intent, []byte(`{}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := drainedWorkspace(context.Background(), root); err == nil {
			t.Fatal("failed launch classified as accepted start")
		}
		if err := os.Remove(intent); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	for _, family := range []string{"persistent-disks", "checkpoint-artifacts", "checkpoint-captures", "ordinary-resume-quarantine"} {
		t.Run("foreign-sibling-"+family, func(t *testing.T) {
			foreign := filepath.Join(workspace, family, strings.Repeat("0", 32))
			if _, err := os.Lstat(foreign); !os.IsNotExist(err) {
				t.Fatal("foreign fixture already exists", err)
			}
			if err := os.MkdirAll(foreign, 0700); err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(foreign)
			if err := os.WriteFile(filepath.Join(foreign, "payload"), []byte("retained unrelated payload"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := drainedWorkspace(context.Background(), root); err == nil {
				t.Fatal("foreign retained sibling accepted", family)
			}
		})
	}
	foreign := filepath.Join(workspace, "ordinary-resume-cleanups", "foreign.json")
	if err := os.WriteFile(foreign, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := drainedWorkspace(context.Background(), root); err == nil {
		t.Fatal("foreign cleanup journal accepted")
	}
	if err := os.Remove(foreign); err != nil {
		t.Fatal(err)
	}
	if err := drainedWorkspace(context.Background(), root); err != nil {
		t.Fatal("restored fixture", err)
	}
}
