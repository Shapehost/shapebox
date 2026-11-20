//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// transitionCleanedWorkspace is a workspace whose lineage ended in a
// completed typed transition cleanup.
func transitionCleanedWorkspace(t *testing.T) (*PersistentManager, TransitionCleanupCommand) {
	t.Helper()
	m, c := transitionFullCleanupFixture(t)
	if result, err := m.CleanupTransitionCheckpoint(context.Background(), c); err != nil || !result.ValidFor(c) {
		t.Fatal("cleanup", err)
	}
	return m, c
}

func TestTransitionCleanedHistoryIsTerminalDrainEvidence(t *testing.T) {
	m, c := transitionCleanedWorkspace(t)
	h, err := VerifyTransitionCleanedCheckpointHistory(context.Background(), m.p.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	op, ok := h.Operations[c.StartOperationID]
	if !ok || op.CommandSHA256 != c.StartCommandSHA256 || op.ProfileSHA256 != c.ProfileSHA256 || h.DiskOwnerOperationID != c.DiskOwnerOperationID || !h.CheckpointResumed[c.StartOperationID] {
		t.Fatalf("history %+v", h)
	}
	// The legacy collected-history verifier refuses every transition record:
	// that is why the drain needs this verifier.
	if _, err = VerifyCollectedCheckpointHistory(context.Background(), m.p.Workspace); err == nil {
		t.Fatal("legacy collected-history verifier accepted a transition lineage")
	}
}

func TestTransitionCleanedHistoryRefusesLookAlikes(t *testing.T) {
	dir := func(m *PersistentManager) string {
		return filepath.Join(m.p.Workspace, "checkpoint-transition-deletions")
	}
	cases := map[string]func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand){
		"completion missing": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			os.Remove(filepath.Join(dir(m), "completed.json"))
		},
		"intent of another cleanup": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			c.OperationID = strings.Repeat("f", 32)
			b, _ := json.Marshal(c)
			os.Remove(filepath.Join(dir(m), "intent.json"))
			if err := os.WriteFile(filepath.Join(dir(m), "intent.json"), b, 0600); err != nil {
				t.Fatal(err)
			}
		},
		"extra file in the deletions": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			os.WriteFile(filepath.Join(dir(m), "stray.json"), []byte("{}"), 0600)
		},
		"retained disk tree": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			os.MkdirAll(filepath.Join(m.p.Workspace, "persistent-disks", c.StartOperationID), 0700)
		},
		"unknown disk tree": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			os.MkdirAll(filepath.Join(m.p.Workspace, "persistent-disks", strings.Repeat("4", 32)), 0700)
		},
		"capture left": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			os.MkdirAll(filepath.Join(m.p.Workspace, "checkpoint-captures", c.Checkpoints[0].CheckpointID), 0700)
		},
		"checkpoint payload reintroduced": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			os.MkdirAll(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Checkpoints[0].CheckpointID), 0700)
		},
		"deletions directory widened": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			os.Chmod(dir(m), 0755)
		},
		"completion is a symlink": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			p := filepath.Join(dir(m), "completed.json")
			os.Rename(p, p+".real")
			os.Symlink(p+".real", p)
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			m, c := transitionCleanedWorkspace(t)
			edit(t, m, c)
			if _, err := VerifyTransitionCleanedCheckpointHistory(context.Background(), m.p.Workspace); err == nil {
				t.Fatal("look-alike accepted")
			}
		})
	}
	t.Run("transition not cleaned", func(t *testing.T) {
		m, _ := transitionFullCleanupFixture(t)
		if _, err := VerifyTransitionCleanedCheckpointHistory(context.Background(), m.p.Workspace); err == nil {
			t.Fatal("uncleaned transition accepted")
		}
	})
}
