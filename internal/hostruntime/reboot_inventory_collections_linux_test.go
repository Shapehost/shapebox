//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func inventoryCollectedFixture(t *testing.T) (RecoveryInventoryRequest, CheckpointCollectResult) {
	t.Helper()
	q, target, resumed, payload := inventoryWarmFixture(t)
	return q, inventoryCollectConsumed(t, q, target, resumed, payload, strings.Repeat("5", 32), nil)
}

// inventoryCollectConsumed collects target, consumed by resumed, with the real
// checkpoint store and the production exact-inode removal planner. Without
// refs it is the version 1 collection; with refs it is the version 2
// collection after those resume disposals (RetireAfterResumeDisposals and
// CollectAfterResumeDisposals), exactly as CollectCheckpoint sequences them.
func inventoryCollectConsumed(t *testing.T, q RecoveryInventoryRequest, target SuspendResult, resumed ResumeResult, payload func(string, int64, os.FileMode) checkpoint.Artifact, operation string, refs []checkpoint.ResumeRetirementDisposalReference) CheckpointCollectResult {
	t.Helper()
	ctx := context.Background()
	root := q.FleetProfile.Workspace
	owner := q.Owners[0].OwnerOperationID
	base := "fleet/" + owner + "/"
	successor := inventoryResuspendConsumed(t, q, target, resumed)
	store, e := openTestOwnedCheckpointStore(filepath.Join(root, base, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	return inventoryCollectConsumedSuccessor(t, ctx, store, q, target, resumed, successor, payload, operation, refs)
}

// inventoryResuspendConsumed suspends target's consumer again: resumed's
// runtime is published, through the real checkpoint store, as a successor
// checkpoint whose source exit is also the consumed resume's exit. It writes
// the successor's suspend records and the resume-exited proof and returns the
// successor's suspended receipt.
func inventoryResuspendConsumed(t *testing.T, q RecoveryInventoryRequest, target SuspendResult, resumed ResumeResult) SuspendResult {
	t.Helper()
	ctx := context.Background()
	root := q.FleetProfile.Workspace
	if e := os.RemoveAll(filepath.Join(filepath.Dir(root), "publication-inputs")); e != nil {
		t.Fatal(e)
	}
	owner := q.Owners[0].OwnerOperationID
	base := "fleet/" + owner + "/"
	next := target.Command
	next.CheckpointID = strings.Repeat("4", 32)
	next.Source.SuspendOperationID = strings.Repeat("3", 32)
	next.Source.StartOperationID = resumed.Command.Identity.OperationID
	next.Source.StartCommandSHA256 = resumed.Command.SHA256()
	next.Source.Generation = resumed.Command.Identity.MachineGeneration
	next.Source.AssignmentID = resumed.Command.Identity.AssignmentID
	next.Source.AssignmentEpoch = resumed.Command.Identity.AssignmentEpoch
	next.IssuedAt = resumed.CompletedAt.Add(time.Second)
	manifest := target.Manifest
	manifest.CheckpointID = next.CheckpointID
	manifest.Source = next.ManifestSource()
	manifest.CreatedAt = next.IssuedAt
	exit := checkpoint.ExitProof{Runtime: resumed.Runtime, ReceiptSHA256: strings.Repeat("d", 64), ExitedAt: manifest.CreatedAt.Add(time.Second)}
	successor := SuspendResult{Version: 1, Command: next, Manifest: manifest, SourceExit: exit, CompletedAt: exit.ExitedAt}
	if !successor.ValidFor(next) {
		t.Fatal("invalid successor fixture")
	}
	// Retry fixtures run on wall-clock time: collection (stamped now) must not
	// precede the successor's completion or the disposals it names.
	if wait := time.Until(successor.CompletedAt); wait > 0 {
		time.Sleep(wait + time.Millisecond)
	}
	store, e := openTestOwnedCheckpointStore(filepath.Join(root, base, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	var sources checkpoint.Sources
	files := []*io.Reader{&sources.Root, &sources.Data, &sources.Memory, &sources.State}
	for i, name := range []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName} {
		f, e := os.Open(filepath.Join(root, base, "checkpoint-artifacts", target.Manifest.CheckpointID, name))
		if e != nil {
			t.Fatal(e)
		}
		*files[i] = f
		defer f.Close()
	}
	if _, e = store.Publish(ctx, manifest, sources); e != nil {
		t.Fatal("publish successor", e)
	}
	for _, reader := range []io.Reader{sources.Root, sources.Data, sources.Memory, sources.State} {
		if e := reader.(*os.File).Close(); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = store.RecordSourceExit(ctx, manifest.CheckpointID, manifest.SHA256(), exit); e != nil {
		t.Fatal("record successor source exit", e)
	}
	if _, e = store.RecordResumeExit(ctx, target.Manifest.CheckpointID, target.Manifest.SHA256(), resumed.Command.ResumeIdentity(), exit); e != nil {
		t.Fatal("record consumed resume exit", e)
	}
	inventoryJSON(t, root, base+"persistent-checkpoints/"+next.Source.SuspendOperationID+".suspend-intent.json", next)
	inventoryJSON(t, root, base+"persistent-checkpoints/"+next.Source.SuspendOperationID+".suspended.json", successor)
	inventoryJSON(t, root, base+"persistent-checkpoints/"+resumed.Command.Identity.OperationID+".resume-exited.json", exit)
	return successor
}

// inventoryCollectConsumedSuccessor is the collection half of
// inventoryCollectConsumed, after inventoryResuspendConsumed.
func inventoryCollectConsumedSuccessor(t *testing.T, ctx context.Context, store *testOwnedStore, q RecoveryInventoryRequest, target SuspendResult, resumed ResumeResult, successor SuspendResult, payload func(string, int64, os.FileMode) checkpoint.Artifact, operation string, refs []checkpoint.ResumeRetirementDisposalReference) CheckpointCollectResult {
	t.Helper()
	root := q.FleetProfile.Workspace
	owner := q.Owners[0].OwnerOperationID
	base := "fleet/" + owner + "/"
	var e error
	command := CheckpointCollectCommand{Version: 1, OperationID: operation, NodeGenerationSHA256: q.OldGeneration.hash(), MachineID: q.Owners[0].MachineID, NodeID: q.NodeID, DiskOwnerOperationID: owner, ProfileSHA256: target.Command.Source.ProfileSHA256, Target: target, Resume: resumed, Successor: successor}
	if len(refs) > 0 {
		command.Version = 2
		command.ResumeDisposals = refs
	}
	if !command.Valid() {
		t.Fatal("collection command invalid")
	}
	inventoryJSON(t, root, base+"checkpoint-collections/"+target.Manifest.CheckpointID+".intent.json", command)
	var collection checkpoint.CollectionReceipt
	if len(refs) > 0 {
		if _, e = store.RetireAfterResumeDisposals(ctx, target.Manifest.CheckpointID, target.Manifest.SHA256(), refs); e != nil {
			t.Fatal("retire consumed checkpoint after disposals", e)
		}
		if collection, e = store.CollectAfterResumeDisposals(ctx, target.Manifest.CheckpointID, target.Manifest.SHA256(), refs); e != nil {
			t.Fatal("collect consumed checkpoint after disposals", e)
		}
	} else {
		if _, e = store.Retire(ctx, target.Manifest.CheckpointID, target.Manifest.SHA256()); e != nil {
			t.Fatal("retire consumed checkpoint", e)
		}
		if collection, e = store.Collect(ctx, target.Manifest.CheckpointID, target.Manifest.SHA256()); e != nil {
			t.Fatal("collect consumed checkpoint", e)
		}
	}
	derived := q.FleetProfile
	derived.Workspace = filepath.Join(root, "fleet", owner)
	derived.UID = 65536
	derived.GID = 65536
	derived.PersistentNetworkMode = "isolated_no_nic"
	if profileHash(derived) != target.Command.Source.ProfileSHA256 {
		t.Fatal("fixture owner profile")
	}

	// Use the production exact-inode removal planner for capture and immutable
	// backing files, then remove only the test-owned consumed runtime tree.
	capture := "checkpoint-captures/" + target.Manifest.CheckpointID
	artifacts := map[string]checkpoint.Artifact{checkpoint.RootFileName: target.Manifest.Artifacts.Root, checkpoint.DataFileName: target.Manifest.Artifacts.Data, checkpoint.MemoryFileName: target.Manifest.Artifacts.Memory, checkpoint.StateFileName: target.Manifest.Artifacts.State}
	for name, a := range artifacts {
		if got := payload(base+capture+"/"+name, a.Bytes, 0600); got != a {
			t.Fatal("capture artifact mismatch")
		}
	}
	if e = checkpointRemoveArtifactFiles(ctx, derived, capture, artifacts, 0600, true); e != nil {
		t.Fatal(e)
	}
	runtime := resumed.Command.Identity.OperationID
	backing := "persistent-disks/" + runtime + "/jails/firecracker/" + runtime + "/root"
	if e = checkpointRemoveArtifactFiles(ctx, derived, backing, map[string]checkpoint.Artifact{"checkpoint-memory.bin": target.Manifest.Artifacts.Memory, "checkpoint-state.bin": target.Manifest.Artifacts.State}, 0444, false); e != nil {
		t.Fatal(e)
	}
	if e = os.RemoveAll(filepath.Join(root, base, "persistent-disks", runtime)); e != nil {
		t.Fatal(e)
	}
	result := CheckpointCollectResult{Version: 1, Command: command, Collection: collection, CompletedAt: time.Now().UTC(), ArtifactsRemoved: true, BackingRemoved: true}
	if !result.ValidFor(command) {
		t.Fatal("invalid collection result")
	}
	inventoryJSON(t, root, base+"checkpoint-collections/"+target.Manifest.CheckpointID+".completed.json", result)
	return result
}
func TestRebootInventoryCompletedCollectionRealPlans(t *testing.T) {
	q, result := inventoryCollectedFixture(t)
	inventoryHistoricalCollectionGroup(t, &q, 61002)
	g, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	if !g.Valid() {
		t.Fatal("invalid collected graph")
	}
	again, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil || again.SHA256() != g.SHA256() {
		t.Fatal("replay changed", e)
	}
	root := q.FleetProfile.Workspace
	owner := q.Owners[0].OwnerOperationID
	base := "fleet/" + owner + "/"
	id := result.Command.Target.Manifest.CheckpointID
	for _, bad := range []string{"missing_completed", "foreign_command", "missing_plan", "plan_inode", "plan_artifact", "missing_exit", "changed_exit", "store_intent", "store_receipt", "ownership", "mixed_group", "provenance", "current_payload", "retired_runtime_present"} {
		t.Run(bad, func(t *testing.T) {
			name := base + "checkpoint-collections/" + id + ".completed.json"
			var mutate func([]byte) []byte
			switch bad {
			case "missing_completed":
			case "foreign_command":
				mutate = func(raw []byte) []byte {
					var r CheckpointCollectResult
					json.Unmarshal(raw, &r)
					r.Command.MachineID = strings.Repeat("9", 32)
					out, _ := json.Marshal(r)
					return out
				}
			case "missing_plan", "plan_inode", "plan_artifact":
				name = base + "checkpoint-cleanup-files/" + snapshotHash("persistent-disks/"+result.Command.Resume.Command.Identity.OperationID+"/jails/firecracker/"+result.Command.Resume.Command.Identity.OperationID+"/root") + ".json"
				if bad != "missing_plan" {
					mutate = func(raw []byte) []byte {
						var p checkpointCleanupFiles
						json.Unmarshal(raw, &p)
						if bad == "plan_inode" {
							p.Directory.Inode++
						} else {
							p.Files[0].Artifact.SHA256 = strings.Repeat("0", 64)
						}
						out, _ := json.Marshal(p)
						return out
					}
				}
			case "missing_exit", "changed_exit":
				name = base + "persistent-checkpoints/" + result.Command.Resume.Command.Identity.OperationID + ".resume-exited.json"
				if bad == "changed_exit" {
					mutate = func(raw []byte) []byte {
						var exit checkpoint.ExitProof
						json.Unmarshal(raw, &exit)
						exit.Runtime.PID++
						out, _ := json.Marshal(exit)
						return out
					}
				}
			case "mixed_group":
				name = base + "checkpoint-artifacts/" + id + ".collection-intent.json"
				mutate = func(raw []byte) []byte { return []byte(strings.Replace(string(raw), `"gid":61002`, `"gid":0`, 1)) }
			case "store_intent":
				name = base + "checkpoint-artifacts/" + id + ".collection-intent.json"
			case "store_receipt":
				name = base + "checkpoint-artifacts/" + id + ".collected.json"
			case "ownership":
				name = base + "checkpoint-artifacts/" + id + ".ownership.json"
			case "provenance":
				name = base + "checkpoint-artifacts/" + id + ".provenance.json"
			case "current_payload":
				name = base + "checkpoint-artifacts/" + result.Command.Successor.Manifest.CheckpointID + "/" + checkpoint.StateFileName
			case "retired_runtime_present":
				dir := filepath.Join(root, base, "persistent-disks", result.Command.Resume.Command.Identity.OperationID)
				if e := os.Mkdir(dir, 0700); e != nil {
					t.Fatal(e)
				}
				defer os.Remove(dir)
				if _, e := InspectRecoveryInventory(context.Background(), q); e == nil {
					t.Fatal("retired current-path residue accepted")
				}
				return
			}
			full := filepath.Join(root, name)
			raw, e := os.ReadFile(full)
			if e != nil {
				t.Fatal(e)
			}
			if mutate == nil {
				parked := filepath.Join(filepath.Dir(root), "negative-"+bad)
				e = os.Rename(full, parked)
				defer os.Rename(parked, full)
			} else {
				defer os.WriteFile(full, raw, 0600)
				e = os.WriteFile(full, mutate(raw), 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e := InspectRecoveryInventory(context.Background(), q); e == nil {
				t.Fatal("missing or foreign historical/current state accepted")
			}
		})
		if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
			t.Fatal("negative fixture failed to restore exact state", bad, e)
		}
	}
}

// Recreate root-owned history from the installed helper's service group while
// keeping the inspecting test process in GID0. Live Store APIs are never called
// after this historical snapshot transform.
func inventoryHistoricalCollectionGroup(t *testing.T, q *RecoveryInventoryRequest, gid int) {
	t.Helper()
	if os.Getegid() != 0 {
		t.Skip("requires root inspector group zero")
	}
	root := q.FleetProfile.Workspace
	owner := q.Owners[0].OwnerOperationID
	for _, name := range []string{filepath.Join(root, "fleet"), filepath.Join(root, "fleet", owner)} {
		if e := os.Chown(name, 0, gid); e != nil {
			t.Fatal(e)
		}
	}
	artifactRoot := filepath.Join(root, "fleet", owner, "checkpoint-artifacts")
	if e := filepath.Walk(artifactRoot, func(name string, info os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		if e = os.Chown(name, 0, gid); e != nil {
			return e
		}
		if strings.HasSuffix(name, ".collection-intent.json") || strings.HasSuffix(name, ".provenance.json") {
			raw, e := os.ReadFile(name)
			if e != nil {
				return e
			}
			raw = []byte(strings.ReplaceAll(string(raw), `"gid":0`, `"gid":61002`))
			return os.WriteFile(name, raw, 0600)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	q.Root.Components[len(q.Root.Components)-1] = inventoryComponent(t, root)
}
