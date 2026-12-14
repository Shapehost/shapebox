//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// checkpointDrainFixture is a workspace whose lineage ended in an ordinary
// checkpoint cleanup after a resumed runtime exited: suspend, resume, stop
// (resume_exited), checkpoint-delete. requested optionally names the workspace
// directory (checkpointProjectionFixture).
func checkpointDrainFixture(t *testing.T, requested ...string) (Profile, SuspendResult) {
	t.Helper()
	requireRootOwnedNamespace(t)
	return checkpointDrainFixtureWith(t, checkpointFixtureOptions{}, requested...)
}

func checkpointDrainFixtureWith(t *testing.T, opts checkpointFixtureOptions, requested ...string) (Profile, SuspendResult) {
	t.Helper()
	p, s, resume, put := checkpointProjectionFixtureWith(t, opts, requested...)
	resume.Identity.MachineGeneration = s.Manifest.Source.Generation + 1
	owner := checkpoint.Ownership{Version: 1, CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256(), Revision: 2, Phase: "retired", SourceExit: &s.SourceExit}
	resumedStatus := observationFixture()
	resumedStatus.OperationID = resume.Identity.OperationID
	resumedStatus.CommandSHA256 = resume.SHA256()
	resumedStatus.ProfileSHA256 = resume.ProfileSHA256
	resumedStatus.StartedAt = resume.IssuedAt
	resumedStatus.RuntimeProfile = &resume.Manifest.Resources
	resumedStatus.RuntimeProfileSHA256 = resume.Manifest.Resources.SHA256()
	runtime := checkpointRuntimeFixture(resume.Identity.OperationID, resume.SHA256(), resume.CurrentCompatibility.HostBootID)
	resumed := ResumeResult{Version: 1, Command: resume, Status: resumedStatus, Runtime: runtime, CompletedAt: resume.IssuedAt}
	if !resumed.ValidFor(resume) {
		t.Fatal("invalid resumed fixture")
	}
	exit := checkpoint.ExitProof{Runtime: runtime, ReceiptSHA256: strings.Repeat("e", 64), ExitedAt: resume.IssuedAt.Add(time.Second)}
	identity := resume.ResumeIdentity()
	owner.Resume = &identity
	owner.Runtime = &runtime
	owner.ResumeExit = &exit
	owner.Revision = 5
	journals := filepath.Join(p.Workspace, "persistent-checkpoints")
	for n, v := range map[string]any{resume.Identity.OperationID + ".resume-intent.json": resume, resume.Identity.OperationID + ".resumed.json": resumed, resume.Identity.OperationID + ".resume-exited.json": exit} {
		if err := writeExclusive(journals, n, v); err != nil {
			t.Fatal(err)
		}
	}
	put(owner)
	root := filepath.Join(p.Workspace, "checkpoint-artifacts")
	if err := os.RemoveAll(filepath.Join(root, s.Manifest.CheckpointID)); err != nil {
		t.Fatal(err)
	}
	receipt := checkpoint.CollectionReceipt{Version: 1, Manifest: s.Manifest, Ownership: owner, CollectedAt: resume.IssuedAt.Add(2 * time.Second)}
	if !receipt.Valid() {
		t.Fatal("invalid collection fixture")
	}
	for n, v := range map[string]any{s.Manifest.CheckpointID + ".collected.json": receipt, s.Manifest.CheckpointID + ".collection-intent.json": map[string]any{"version": 1, "manifest": s.Manifest, "ownership": owner}} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(root, n), append(raw, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	status := observationFixture()
	status.OperationID = s.Manifest.Source.StartOperationID
	status.CommandSHA256 = s.Manifest.Source.StartCommandSHA256
	status.ProfileSHA256 = profileHash(p)
	status.StartedAt = s.Manifest.CreatedAt
	status.RuntimeProfile = &s.Manifest.Resources
	status.RuntimeProfileSHA256 = s.Manifest.Resources.SHA256()
	dir, err := checkpointDirectory(p.Workspace, "persistent")
	if err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, status.OperationID+".started.json", status); err != nil {
		t.Fatal(err)
	}
	c := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("9", 32), MachineID: s.Manifest.Source.MachineID, NodeID: s.Manifest.Source.NodeID, NodeGenerationSHA256: s.Manifest.Source.NodeGenerationSHA256, StartOperationID: resume.Identity.OperationID, StartCommandSHA256: resume.SHA256(), DiskOwnerOperationID: s.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: profileHash(p), Checkpoints: []CheckpointPin{{CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256()}}}
	deleted := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.StartOperationID, CommandSHA256: c.StartCommandSHA256, DeleteOperationID: c.OperationID, ProfileSHA256: c.ProfileSHA256, DeletedAt: resume.IssuedAt.Add(2 * time.Second), RuntimeStopped: true, DisksRemoved: true}
	result := CheckpointCleanupResult{Version: 1, Command: c, Deleted: deleted, CompletedAt: resume.IssuedAt.Add(2 * time.Second), ArtifactsRemoved: true}
	dir, err = checkpointDirectory(p.Workspace, "checkpoint-deletions")
	if err != nil {
		t.Fatal(err)
	}
	for n, v := range map[string]any{"intent.json": c, "completed.json": result} {
		if err = writeExclusive(dir, n, v); err != nil {
			t.Fatal(err)
		}
	}
	relative := filepath.Join("checkpoint-captures", s.Manifest.CheckpointID)
	plan := checkpointCleanupFiles{Version: 1, RelativeDirectory: relative, Directory: ObjectIdentity{Device: 1, Inode: 1}}
	for _, entry := range []struct {
		name string
		a    checkpoint.Artifact
	}{{checkpoint.DataFileName, s.Manifest.Artifacts.Data}, {checkpoint.MemoryFileName, s.Manifest.Artifacts.Memory}, {checkpoint.RootFileName, s.Manifest.Artifacts.Root}, {checkpoint.StateFileName, s.Manifest.Artifacts.State}} {
		plan.Files = append(plan.Files, checkpointCleanupFile{Name: entry.name, Artifact: entry.a, Mode: 0600, Object: ObjectIdentity{Device: 1, Inode: uint64(len(plan.Files) + 2)}})
	}
	dir, err = checkpointDirectory(p.Workspace, "checkpoint-cleanup-files")
	if err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, snapshotHash(relative)+".json", plan); err != nil {
		t.Fatal(err)
	}
	relative = filepath.Join("persistent-disks", resume.Identity.OperationID, "jails", "firecracker", resume.Identity.OperationID, "root")
	plan = checkpointCleanupFiles{Version: 1, RelativeDirectory: relative, Directory: ObjectIdentity{Device: 1, Inode: 20}, Files: []checkpointCleanupFile{{Name: "checkpoint-memory.bin", Artifact: s.Manifest.Artifacts.Memory, Mode: 0444, Object: ObjectIdentity{Device: 1, Inode: 21}}, {Name: "checkpoint-state.bin", Artifact: s.Manifest.Artifacts.State, Mode: 0444, Object: ObjectIdentity{Device: 1, Inode: 22}}}}
	if err = writeExclusive(dir, snapshotHash(relative)+".json", plan); err != nil {
		t.Fatal(err)
	}
	return p, s
}
func TestCollectedCheckpointDrainRequiresExactCompleteAbsentGraph(t *testing.T) {
	for _, kind := range []string{"valid", "partial", "live", "foreign-store", "foreign-plan", "reintroduced-runtime", "reintroduced-capture"} {
		t.Run(kind, func(t *testing.T) {
			p, s := checkpointDrainFixture(t)
			switch kind {
			case "partial":
				if err := os.Remove(filepath.Join(p.Workspace, "checkpoint-deletions", "completed.json")); err != nil {
					t.Fatal(err)
				}
			case "live":
				raw, err := json.Marshal(checkpoint.Ownership{Version: 1, CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256(), Revision: 1, Phase: "source_exited", SourceExit: &s.SourceExit})
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(p.Workspace, "checkpoint-artifacts", s.Manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); err != nil {
					t.Fatal(err)
				}
			case "foreign-store":
				if err := os.Mkdir(filepath.Join(p.Workspace, "checkpoint-artifacts", "unknown-payload"), 0700); err != nil {
					t.Fatal(err)
				}
			case "foreign-plan":
				if err := os.WriteFile(filepath.Join(p.Workspace, "checkpoint-cleanup-files", "foreign.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "reintroduced-runtime":
				if err := os.MkdirAll(filepath.Join(p.Workspace, "persistent-disks", s.Manifest.Source.StartOperationID), 0700); err != nil {
					t.Fatal(err)
				}
			case "reintroduced-capture":
				if err := os.MkdirAll(filepath.Join(p.Workspace, "checkpoint-captures", s.Manifest.CheckpointID), 0700); err != nil {
					t.Fatal(err)
				}
			}
			history, err := VerifyCollectedCheckpointHistory(context.Background(), p.Workspace)
			if kind == "valid" {
				if err != nil || history.Operations[s.Manifest.Source.StartOperationID].CommandSHA256 != s.Manifest.Source.StartCommandSHA256 {
					t.Fatal("valid collected metadata", err)
				}
			} else if err == nil {
				t.Fatal("unsafe history accepted")
			}
		})
	}
}

func TestCheckpointDrainMetadataMaximumExpectedInventory(t *testing.T) {
	requireRootOwnedNamespace(t)
	p, _, _, _ := checkpointProjectionFixture(t)
	dir, err := checkpointDirectory(p.Workspace, "maximum-metadata")
	if err != nil {
		t.Fatal(err)
	}
	allowed := make(map[string]bool, 3072)
	for i := 0; i < 3072; i++ {
		name := fmt.Sprintf("%04d.json", i)
		allowed[name] = true
		if err = os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = checkpointDrainMetadataInventory(context.Background(), p.Workspace, "maximum-metadata", allowed); err != nil {
		t.Fatal("maximum canonical inventory rejected", err)
	}
	if err = os.WriteFile(filepath.Join(dir, "foreign"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = checkpointDrainMetadataInventory(context.Background(), p.Workspace, "maximum-metadata", allowed); err == nil {
		t.Fatal("foreign entry accepted at maximum")
	}
}
