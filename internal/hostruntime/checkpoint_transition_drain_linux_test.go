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
// completed typed transition cleanup, with the source runtime's start record
// (the on-disk fixture does not write one; a launched source always has it).
func transitionCleanedWorkspace(t *testing.T) (*PersistentManager, TransitionCleanupCommand) {
	t.Helper()
	m, c := transitionFullCleanupFixture(t)
	if result, err := m.CleanupTransitionCheckpoint(context.Background(), c); err != nil || !result.ValidFor(c) {
		t.Fatal("cleanup", err)
	}
	g, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range g.suspended {
		writeTransitionDrainStarted(t, m, s)
	}
	return m, c
}

func writeTransitionDrainStarted(t *testing.T, m *PersistentManager, s SuspendResult) {
	t.Helper()
	status := observationFixture()
	status.OperationID = s.Manifest.Source.StartOperationID
	status.CommandSHA256 = s.Manifest.Source.StartCommandSHA256
	status.ProfileSHA256 = profileHash(m.p)
	status.StartedAt = s.Manifest.CreatedAt.Add(-1)
	status.RuntimeProfile = &s.Manifest.Resources
	status.RuntimeProfileSHA256 = s.Manifest.Resources.SHA256()
	// The lineage's own shape limits, as the helper's start record carries
	// them (observationFixture's are the default shape's).
	status.Evidence.CgroupLimits = runtimeCgroupLimits(s.Manifest.Resources)
	dir, err := checkpointDirectory(m.p.Workspace, "persistent")
	if err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, status.OperationID+".started.json", status); err != nil {
		t.Fatal(err)
	}
}

func TestTransitionCleanedHistoryIsTerminalDrainEvidence(t *testing.T) {
	m, c := transitionCleanedWorkspace(t)
	h, err := VerifyTransitionCleanedCheckpointHistory(context.Background(), m.p.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	op, ok := h.Operations[c.StartOperationID]
	if !ok || op.CommandSHA256 != c.StartCommandSHA256 || op.ProfileSHA256 != c.ProfileSHA256 || h.DiskOwnerOperationID != c.DiskOwnerOperationID || !h.CheckpointResumed[c.StartOperationID] || op.ExitedAt.IsZero() {
		t.Fatalf("history %+v", h)
	}
	if len(h.Operations) != 2 {
		t.Fatalf("operations %+v", h.Operations)
	}
	for id, op := range h.Operations {
		if id != c.StartOperationID && (op.StartedAt.IsZero() || op.ExitedAt.IsZero()) {
			t.Fatalf("source operation without its start record %+v", op)
		}
	}
	// The legacy collected-history verifier refuses every transition record:
	// that is why the drain needs this verifier.
	if _, err = VerifyCollectedCheckpointHistory(context.Background(), m.p.Workspace); err == nil {
		t.Fatal("legacy collected-history verifier accepted a transition lineage")
	}
}

// TestTransitionCleanedHistoryRefusesLookAlikes: each case is refused by one
// layer of the verifier (named per case), so reverting that layer fails it.
// The drain skips every family below once the verifier accepts.
func TestTransitionCleanedHistoryRefusesLookAlikes(t *testing.T) {
	other := strings.Repeat("7", 32)
	deletions := func(m *PersistentManager) string {
		return filepath.Join(m.p.Workspace, "checkpoint-transition-deletions")
	}
	mustMkdir := func(t *testing.T, path string) {
		t.Helper()
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite := func(t *testing.T, path string, b []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	plans := func(t *testing.T, m *PersistentManager) []string {
		t.Helper()
		entries, err := os.ReadDir(filepath.Join(m.p.Workspace, "checkpoint-cleanup-files"))
		if err != nil || len(entries) < 2 {
			t.Fatal("fixture plans", err, len(entries))
		}
		var names []string
		for _, e := range entries {
			names = append(names, filepath.Join(m.p.Workspace, "checkpoint-cleanup-files", e.Name()))
		}
		return names
	}
	cases := map[string]func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand){
		// trusted(workspace)
		"workspace group-writable": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			os.Chmod(m.p.Workspace, 0775)
		},
		// completed.json read/decode
		"completion missing": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			os.Remove(filepath.Join(deletions(m), "completed.json"))
		},
		"completion is a symlink": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			p := filepath.Join(deletions(m), "completed.json")
			os.Rename(p, p+".real")
			os.Symlink(p+".real", p)
		},
		// transitionCleanupCompletedAt (shared with the manager's replay)
		"intent of another cleanup": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			c.OperationID = strings.Repeat("f", 32)
			b, _ := json.Marshal(c)
			os.Remove(filepath.Join(deletions(m), "intent.json"))
			mustWrite(t, filepath.Join(deletions(m), "intent.json"), b)
		},
		"cleanup of another node generation": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			// Intent and completion agree with each other, not with the lineage.
			raw, _ := os.ReadFile(filepath.Join(deletions(m), "completed.json"))
			var result TransitionCleanupResult
			if json.Unmarshal(raw, &result) != nil {
				t.Fatal("completion")
			}
			result.Command.NodeGenerationSHA256 = strings.Repeat("8", 64)
			if !result.ValidFor(result.Command) {
				t.Fatal("look-alike must stay a valid cleanup result")
			}
			for name, v := range map[string]any{"intent.json": result.Command, "completed.json": result} {
				b, _ := json.Marshal(v)
				os.Remove(filepath.Join(deletions(m), name))
				mustWrite(t, filepath.Join(deletions(m), name), b)
			}
		},
		"extra file in the deletions": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustWrite(t, filepath.Join(deletions(m), "stray.json"), []byte("{}"))
		},
		"deletions directory widened": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			os.Chmod(deletions(m), 0755)
		},
		"retained disk tree": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustMkdir(t, filepath.Join(m.p.Workspace, "persistent-disks", c.StartOperationID))
		},
		"unknown disk tree": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustMkdir(t, filepath.Join(m.p.Workspace, "persistent-disks", other))
		},
		"capture left": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustMkdir(t, filepath.Join(m.p.Workspace, "checkpoint-captures", c.Checkpoints[0].CheckpointID))
		},
		"unknown capture": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustMkdir(t, filepath.Join(m.p.Workspace, "checkpoint-captures", other))
		},
		// transitionCleanedStoreTerminal: pin receipt
		"pinned collection receipt replaced": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			p := filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Checkpoints[0].CheckpointID+".collected.json")
			os.Remove(p)
			mustWrite(t, p, []byte(`{"version":1}`+"\n"))
		},
		// transitionCleanedStoreTerminal: store inventory
		"checkpoint payload reintroduced": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustMkdir(t, filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Checkpoints[0].CheckpointID))
		},
		"unrelated payload in the store": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustMkdir(t, filepath.Join(m.p.Workspace, "checkpoint-artifacts", other))
		},
		"unrelated record in the store": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustWrite(t, filepath.Join(m.p.Workspace, "checkpoint-artifacts", other+".collected.json"), []byte("{}\n"))
		},
		// transitionCleanedFamiliesTerminal: quarantines
		"resume quarantine tree": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustMkdir(t, filepath.Join(m.p.Workspace, "checkpoint-resume-quarantine", other))
		},
		"transition quarantine tree": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustMkdir(t, filepath.Join(m.p.Workspace, "checkpoint-transition-quarantine", other))
		},
		"ambiguous quarantine tree": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustMkdir(t, filepath.Join(m.p.Workspace, "checkpoint-transition-ambiguous-quarantine", other))
		},
		"ordinary quarantine tree": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustMkdir(t, filepath.Join(m.p.Workspace, "ordinary-resume-quarantine", other))
		},
		// transitionCleanedFamiliesTerminal: ordinary collection completions
		"ordinary collection completion without intent": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			mustWrite(t, filepath.Join(m.p.Workspace, "checkpoint-collections", other+".completed.json"), []byte("{}\n"))
		},
		// transitionCleanedFamiliesTerminal: cleanup plans
		"unrelated cleanup plan": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			// Well formed and empty: only the name inventory refuses it.
			raw, _ := os.ReadFile(plans(t, m)[0])
			var plan checkpointCleanupFiles
			if json.Unmarshal(raw, &plan) != nil {
				t.Fatal("plan")
			}
			plan.RelativeDirectory, plan.Files = "", nil
			raw, _ = json.Marshal(plan)
			mustWrite(t, filepath.Join(m.p.Workspace, "checkpoint-cleanup-files", strings.Repeat("0", 64)+".json"), raw)
		},
		"cleanup plan of another directory": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			p := plans(t, m)[0]
			raw, _ := os.ReadFile(p)
			var plan checkpointCleanupFiles
			if json.Unmarshal(raw, &plan) != nil {
				t.Fatal("plan")
			}
			plan.RelativeDirectory = filepath.Join("checkpoint-captures", strings.Repeat("7", 32))
			raw, _ = json.Marshal(plan)
			os.Remove(p)
			mustWrite(t, p, raw)
		},
		"cleanup plan of another artifact": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			p := plans(t, m)[0]
			raw, _ := os.ReadFile(p)
			var plan checkpointCleanupFiles
			if json.Unmarshal(raw, &plan) != nil || len(plan.Files) == 0 {
				t.Fatal("plan")
			}
			plan.Files[0].Artifact.SHA256 = strings.Repeat("e", 64)
			raw, _ = json.Marshal(plan)
			os.Remove(p)
			mustWrite(t, p, raw)
		},
		"cleanup plans widened": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			os.Chmod(filepath.Join(m.p.Workspace, "checkpoint-cleanup-files"), 0750)
		},
		"cleanup plans swapped": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			names := plans(t, m)
			a, _ := os.ReadFile(names[0])
			b, _ := os.ReadFile(names[1])
			os.Remove(names[0])
			os.Remove(names[1])
			mustWrite(t, names[0], b)
			mustWrite(t, names[1], a)
		},
		// source start record
		"source start record missing": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			entries, _ := os.ReadDir(filepath.Join(m.p.Workspace, "persistent"))
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".started.json") {
					os.Remove(filepath.Join(m.p.Workspace, "persistent", e.Name()))
				}
			}
		},
		"source start record of another command": func(t *testing.T, m *PersistentManager, c TransitionCleanupCommand) {
			entries, _ := os.ReadDir(filepath.Join(m.p.Workspace, "persistent"))
			for _, e := range entries {
				p := filepath.Join(m.p.Workspace, "persistent", e.Name())
				var status PersistentStatus
				raw, _ := os.ReadFile(p)
				if json.Unmarshal(raw, &status) != nil {
					t.Fatal("start record")
				}
				status.CommandSHA256 = strings.Repeat("9", 64)
				raw, _ = json.Marshal(status)
				os.Remove(p)
				mustWrite(t, p, raw)
			}
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			m, c := transitionCleanedWorkspace(t)
			if _, err := VerifyTransitionCleanedCheckpointHistory(context.Background(), m.p.Workspace); err != nil {
				t.Fatal("fixture refused before the edit", err)
			}
			edit(t, m, c)
			if _, err := VerifyTransitionCleanedCheckpointHistory(context.Background(), m.p.Workspace); err == nil {
				t.Fatal("look-alike accepted")
			}
		})
	}
	t.Run("lineage runtime network left", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("root required for /run/netns")
		}
		m, c := transitionCleanedWorkspace(t)
		if err := os.MkdirAll("/run/netns", 0755); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join("/run/netns", "ac-persistent-"+c.StartOperationID)
		if err := os.WriteFile(p, nil, 0600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(p)
		if _, err := VerifyTransitionCleanedCheckpointHistory(context.Background(), m.p.Workspace); err == nil {
			t.Fatal("runtime network accepted")
		}
	})
	t.Run("transition not cleaned", func(t *testing.T) {
		m, _ := transitionFullCleanupFixture(t)
		if _, err := VerifyTransitionCleanedCheckpointHistory(context.Background(), m.p.Workspace); err == nil {
			t.Fatal("uncleaned transition accepted")
		}
	})
}

// TestTransitionCollectionsCompleteRefusesInterruptedCollection: accounting
// (transitionCollectedDisk) accepts a typed collection intent without its
// completion; the drain must not. A valid interrupted intent needs a successor
// lineage this fixture does not have, so the inventory is tested directly.
func TestTransitionCollectionsCompleteRefusesInterruptedCollection(t *testing.T) {
	ws := t.TempDir()
	if err := os.Chmod(ws, 0700); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("6", 32)
	dir := filepath.Join(ws, "checkpoint-transition-collections")
	if err := transitionCollectionsComplete(ws, map[string]bool{}); err != nil {
		t.Fatal("absent family", err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{id + ".intent.json", id + ".completed.json"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("{}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := transitionCollectionsComplete(ws, map[string]bool{id: true}); err != nil {
		t.Fatal("completed collection refused", err)
	}
	if err := transitionCollectionsComplete(ws, map[string]bool{}); err == nil {
		t.Fatal("collection without verified completion accepted")
	}
	if err := os.Remove(filepath.Join(dir, id+".completed.json")); err != nil {
		t.Fatal(err)
	}
	if err := transitionCollectionsComplete(ws, map[string]bool{}); err == nil {
		t.Fatal("interrupted collection accepted")
	}
}
