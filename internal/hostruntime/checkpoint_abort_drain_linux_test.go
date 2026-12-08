//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCollectedAbortDrainNeverInventsRuntimeInterval(t *testing.T) {
	for _, kind := range []string{"valid", "missing_fence", "reintroduced_launch"} {
		t.Run(kind, func(t *testing.T) {
			p, s := checkpointDrainFixture(t)
			id := strings.Repeat("f", 32)
			var old ResumeCommand
			raw, e := os.ReadFile(filepath.Join(p.Workspace, "persistent-checkpoints", id+".resume-intent.json"))
			if e != nil || json.Unmarshal(raw, &old) != nil {
				t.Fatal(e)
			}
			old.MachineCommandSHA256 = strings.Repeat("7", 64)
			for _, suffix := range []string{".resume-intent.json", ".resumed.json", ".resume-exited.json"} {
				if e = os.Remove(filepath.Join(p.Workspace, "persistent-checkpoints", id+suffix)); e != nil {
					t.Fatal(e)
				}
			}
			relative := filepath.Join("persistent-disks", id, "jails", "firecracker", id, "root")
			if e = os.Remove(filepath.Join(p.Workspace, "checkpoint-cleanup-files", snapshotHash(relative)+".json")); e != nil {
				t.Fatal(e)
			}
			now := time.Now().UTC()
			q := CheckpointResumeRefusalProbe{Version: 1, ChallengeID: strings.Repeat("8", 32), Resume: old, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Second)}
			current := old.CurrentCompatibility
			current.MicrocodeFingerprintSHA256 = strings.Repeat("3", 64)
			refusal := CheckpointResumeRefusalResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), CurrentCompatibility: current, SourceExit: s.SourceExit, OwnershipRevision: 1, ObservedAt: now, Classification: CheckpointResumeRefusalClassification}
			command := CheckpointAbortCommand{Version: 1, OperationID: strings.Repeat("5", 32), Resume: old, Refusal: refusal, IssuedAt: now}
			aborted := CheckpointAbortResult{Version: 1, Command: command, FenceSHA256: command.FenceSHA256(), SourceExit: s.SourceExit, OwnershipRevision: 1, CompletedAt: now}
			if !aborted.ValidFor(command) {
				t.Fatal("abort fixture")
			}
			owner := checkpoint.Ownership{Version: 1, CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256(), Revision: 2, Phase: "retired", SourceExit: &s.SourceExit}
			collection := checkpoint.CollectionReceipt{Version: 1, Manifest: s.Manifest, Ownership: owner, CollectedAt: now}
			if !collection.Valid() {
				t.Fatal("collection fixture")
			}
			write := func(path string, v any) {
				t.Helper()
				b, e := json.Marshal(v)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(filepath.Join(p.Workspace, path), append(b, '\n'), 0600); e != nil {
					t.Fatal(e)
				}
			}
			write("persistent-checkpoints/"+id+".abort-intent.json", command)
			write("persistent-checkpoints/"+id+".aborted.json", aborted)
			write("checkpoint-artifacts/"+s.Manifest.CheckpointID+".ownership.json", owner)
			write("checkpoint-artifacts/"+s.Manifest.CheckpointID+".collected.json", collection)
			var cleanup CheckpointCleanupCommand
			raw, e = os.ReadFile(filepath.Join(p.Workspace, "checkpoint-deletions/intent.json"))
			if e != nil || json.Unmarshal(raw, &cleanup) != nil {
				t.Fatal(e)
			}
			cleanup.Abort = &aborted
			cleanup.StartOperationID = s.Manifest.Source.StartOperationID
			cleanup.StartCommandSHA256 = s.Manifest.Source.StartCommandSHA256
			result := CheckpointCleanupResult{Version: 1, Command: cleanup, Deleted: DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: cleanup.StartOperationID, CommandSHA256: cleanup.StartCommandSHA256, DeleteOperationID: cleanup.OperationID, ProfileSHA256: cleanup.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}, CompletedAt: now, ArtifactsRemoved: true}
			if !result.ValidFor(cleanup) {
				t.Fatal("cleanup fixture")
			}
			write("checkpoint-deletions/intent.json", cleanup)
			write("checkpoint-deletions/completed.json", result)
			if kind == "missing_fence" {
				if e = os.Remove(filepath.Join(p.Workspace, "persistent-checkpoints", id+".abort-intent.json")); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "reintroduced_launch" {
				if e = os.MkdirAll(filepath.Join(p.Workspace, "persistent-ownership"), 0700); e != nil {
					t.Fatal(e)
				}
				write("persistent-ownership/"+id+".prepared.json", map[string]any{"version": 1})
			}
			history, e := VerifyCollectedCheckpointHistory(context.Background(), p.Workspace)
			if kind != "valid" {
				if e == nil {
					t.Fatal("unsafe drain accepted")
				}
				return
			}
			if e != nil || history.Unlaunched[id] != old.SHA256() {
				t.Fatal("valid abort graph", e)
			}
			if _, ok := history.Operations[id]; ok {
				t.Fatal("unlaunched alias acquired runtime interval")
			}
			if history.Operations[cleanup.StartOperationID].CommandSHA256 != cleanup.StartCommandSHA256 {
				t.Fatal("physical source lost")
			}
		})
	}
}
