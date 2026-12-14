//go:build linux

package hostruntime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// checkpointDeletedInventory is a real protected root whose owner went
// through the real checkpoint delete writer (PersistentFleet.CleanupCheckpoint)
// after a real published suspend: plainly suspended, or after the production
// refusal probe and abort executor fenced a warm resume (incompatible, or the
// accepted D1 integrity refusal of a same-inode corruption of the published
// memory or state). CKP-102, design docs/design/reboot-checkpoint-deleted-owner.md
// §7.2.
type checkpointDeletedInventory struct {
	q         RecoveryInventoryRequest
	suspended SuspendResult
	command   CheckpointCleanupCommand
	result    CheckpointCleanupResult
	abort     *CheckpointAbortResult
}

func (f checkpointDeletedInventory) owner() string { return f.q.Owners[0].OwnerOperationID }
func (f checkpointDeletedInventory) base() string {
	return filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.owner())
}
func (f checkpointDeletedInventory) rel(name string) string {
	return "fleet/" + f.owner() + "/" + name
}
func (f checkpointDeletedInventory) id() string { return f.suspended.Manifest.CheckpointID }

// binding is the binding the control plane derives for this delete.
func (f checkpointDeletedInventory) binding() RebootCheckpointDeletedOwnerBinding {
	return RebootCheckpointDeletedOwnerBinding{OwnerOperationID: f.owner(), CleanupOperationID: f.command.OperationID, CheckpointID: f.id(), StartOperationID: f.command.StartOperationID, CommandSHA256: f.command.SHA256(), ResultSHA256: snapshotHash(f.result)}
}

// checkpointDeletedVariants are the accepted version 1 closures.
var checkpointDeletedVariants = []string{"suspended", "incompatible", checkpoint.MemoryFileName, checkpoint.StateFileName}

// newCheckpointDeletedInventory builds the variant and runs the real delete.
func newCheckpointDeletedInventory(t *testing.T, variant string) checkpointDeletedInventory {
	t.Helper()
	f, fleet := prepareCheckpointDeleteInventory(t, variant)
	f.result = runCheckpointDelete(t, fleet, f.command)
	return f
}

func prepareCheckpointDeleteInventory(t *testing.T, variant string) (checkpointDeletedInventory, *PersistentFleet) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the checkpoint delete removes root-owned captures")
	}
	var q RecoveryInventoryRequest
	var fleet *PersistentFleet
	var abort *CheckpointAbortResult
	var suspended SuspendResult
	switch variant {
	case "suspended":
		var resume ResumeResult
		q, suspended, resume, _, _ = inventoryCheckpointFixtureClaim(t, nil, false, false)
		// A plainly suspended owner: no warm alias was ever written.
		if e := os.Remove(filepath.Join(q.FleetProfile.Workspace, "fleet", resume.Command.Identity.OperationID+".json")); e != nil {
			t.Fatal(e)
		}
		fleet = &PersistentFleet{ctx: context.Background(), p: q.FleetProfile, dir: filepath.Join(q.FleetProfile.Workspace, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{}}
	default:
		damage := variant
		if variant == "incompatible" {
			damage = ""
		}
		a := newAbortedCheckpointInventory(t, damage, true)
		q, fleet = a.q, a.fleet
		result := a.abort
		abort = &result
		raw, e := os.ReadFile(filepath.Join(a.base(), "persistent-checkpoints", a.resume.Manifest.Source.SuspendOperationID+".suspended.json"))
		if e != nil || decode(raw, &suspended) != nil {
			t.Fatal("suspended record", e)
		}
	}
	f := checkpointDeletedInventory{q: q, suspended: suspended, abort: abort}
	manifest := suspended.Manifest
	stageCheckpointCapture(t, f.base(), manifest)
	if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
		t.Fatal("owner before its checkpoint delete refused", e)
	}
	src := suspended.Command.Source
	f.command = CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("7", 32), MachineID: src.MachineID, NodeID: q.NodeID, NodeGenerationSHA256: q.OldGeneration.hash(), StartOperationID: src.StartOperationID, StartCommandSHA256: src.StartCommandSHA256, DiskOwnerOperationID: src.DiskOwnerOperationID, ProfileSHA256: src.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: manifest.CheckpointID, ManifestSHA256: manifest.SHA256()}}, Abort: abort}
	return f, fleet
}

// stageCheckpointCapture writes the capture staging a suspend leaves beside
// the published store: root-owned copies equal to the manifest, which the
// delete removes under its exact-inode plan.
func stageCheckpointCapture(t *testing.T, base string, manifest checkpoint.Manifest) {
	t.Helper()
	capture := filepath.Join(base, "checkpoint-captures", manifest.CheckpointID)
	if e := os.MkdirAll(capture, 0700); e != nil {
		t.Fatal(e)
	}
	for name, artifact := range map[string]checkpoint.Artifact{checkpoint.RootFileName: manifest.Artifacts.Root, checkpoint.DataFileName: manifest.Artifacts.Data, checkpoint.MemoryFileName: manifest.Artifacts.Memory, checkpoint.StateFileName: manifest.Artifacts.State} {
		file, e := os.OpenFile(filepath.Join(capture, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		if e = file.Truncate(artifact.Bytes); e != nil {
			t.Fatal(e)
		}
		file.Close()
	}
}

// runCheckpointDelete runs the real writer (CleanupCheckpoint) for c through
// the owner's manager, built exactly as the fleet's checkpoint admission
// builds it.
func runCheckpointDelete(t *testing.T, fleet *PersistentFleet, c CheckpointCleanupCommand) CheckpointCleanupResult {
	t.Helper()
	result, e := attemptCheckpointDelete(t, fleet, c)
	if e != nil || !result.ValidFor(c) {
		t.Fatal("checkpoint delete", e)
	}
	return result
}

func attemptCheckpointDelete(t *testing.T, fleet *PersistentFleet, c CheckpointCleanupCommand) (CheckpointCleanupResult, error) {
	t.Helper()
	if !c.Valid() {
		t.Fatal("invalid checkpoint delete command")
	}
	entries, e := fleet.entries()
	if e != nil {
		t.Fatal(e)
	}
	source, ok := entries[c.DiskOwnerOperationID]
	if !ok {
		t.Fatal("owner route")
	}
	p := fleet.p
	p.RuntimeProfile = cloneRuntimeProfile(source.RuntimeProfile)
	p.RuntimeProfileSHA256 = source.RuntimeProfileSHA256
	p.Workspace = filepath.Join(fleet.dir, source.Owner)
	p.UID, p.GID = source.RuntimeUID, source.RuntimeGID
	p.PersistentNetworkMode = source.NetworkMode
	p.networkWorkspace = fleet.p.Workspace
	m := &PersistentManager{ctx: context.Background(), p: p}
	result, e := m.CleanupCheckpoint(context.Background(), c)
	if m.lock != nil {
		m.lock.Close()
		m.lock = nil
	}
	return result, e
}

// Interrupt the real D1 delete at both journal creates. Missing records can
// be written on exact replay. An empty exclusive record requires recovery.
func TestRebootInventoryCheckpointDeletionInterruptedCreates(t *testing.T) {
	for _, name := range []string{"intent.json", "completed.json"} {
		for _, after := range []bool{false, true} {
			stage := "before-"
			if after {
				stage = "after-"
			}
			t.Run(stage+name, func(t *testing.T) {
				f, fleet := prepareCheckpointDeleteInventory(t, checkpoint.MemoryFileName)
				interrupted := errors.New("interrupted checkpoint delete")
				setDurableHook(t, func(op durableOp) error {
					if op.Kind == "create" && op.Label == "exclusive:"+name && op.Done == after && op.Err == nil {
						return interrupted
					}
					return nil
				})
				_, err := attemptCheckpointDelete(t, fleet, f.command)
				durableHook = nil
				if !errors.Is(err, interrupted) {
					t.Fatal("missed create", err)
				}
				requireAbortInventoryRefusal(t, f.q, RecoveryRefusalUnfinishedCheckpointDeletion)
				if after {
					if _, err := attemptCheckpointDelete(t, fleet, f.command); err == nil {
						t.Fatal("replay accepted an empty record")
					}
					requireAbortInventoryRefusal(t, f.q, RecoveryRefusalUnfinishedCheckpointDeletion)
					return
				}
				runCheckpointDelete(t, fleet, f.command)
				if _, err := InspectRecoveryInventory(context.Background(), f.q); err != nil {
					t.Fatal("completed replay refused", err)
				}
			})
		}
	}
}

// TestRebootInventoryAcceptsCheckpointDeletedOwner is the CKP-102 CD1 case:
// every version 1 closure the real writer leaves is accepted read-only, with
// the delete's records bound by the digests the control plane derives, and
// every pin's store collection read by the reader its command assigns.
func TestRebootInventoryAcceptsCheckpointDeletedOwner(t *testing.T) {
	for _, variant := range checkpointDeletedVariants {
		t.Run(variant, func(t *testing.T) {
			f := newCheckpointDeletedInventory(t, variant)
			before := inventoryTree(t, f.q.Root.AllowedParent.Path)
			g, e := InspectRecoveryInventory(context.Background(), f.q)
			if e != nil {
				t.Fatal("checkpoint-deleted owner refused", e)
			}
			second, e := InspectRecoveryInventory(context.Background(), f.q)
			if e != nil || second.SHA256() != g.SHA256() {
				t.Fatal("read-only replay differs", e)
			}
			after := inventoryTree(t, f.q.Root.AllowedParent.Path)
			if len(before) != len(after) {
				t.Fatalf("object count changed %d -> %d", len(before), len(after))
			}
			for name, entry := range before {
				if after[name] != entry {
					t.Fatalf("inventory changed %s", name)
				}
			}
			intent, completed := f.rel(checkpointCleanupFamily+"/intent.json"), f.rel(checkpointCleanupFamily+"/completed.json")
			if n, ok := inventoryNode(g, intent); !ok || n.Kind != "intent" || n.OwnerOperationID != f.owner() || n.ContentSHA256 != f.command.SHA256() {
				t.Fatal("delete intent node", n)
			}
			if n, ok := inventoryNode(g, completed); !ok || n.Kind != "result" || n.ContentSHA256 != snapshotHash(f.result) {
				t.Fatal("delete receipt node", n)
			}
			if !RebootCheckpointDeletedOwnerBound(g, f.binding()) || !RebootCheckpointDeletedOwnerHasRecords(f.owner(), map[string]bool{intent: true}) {
				t.Fatal("control-plane binding not registered")
			}
			for name, change := range map[string]func(*RebootCheckpointDeletedOwnerBinding){
				"command": func(b *RebootCheckpointDeletedOwnerBinding) { b.CommandSHA256 = snapshotHash(b.CommandSHA256) },
				"result":  func(b *RebootCheckpointDeletedOwnerBinding) { b.ResultSHA256 = snapshotHash(b.ResultSHA256) },
				"owner":   func(b *RebootCheckpointDeletedOwnerBinding) { b.OwnerOperationID = strings.Repeat("6", 32) },
				"start":   func(b *RebootCheckpointDeletedOwnerBinding) { b.StartOperationID = strings.Repeat("6", 32) },
				"swapped": func(b *RebootCheckpointDeletedOwnerBinding) {
					b.CommandSHA256, b.ResultSHA256 = b.ResultSHA256, b.CommandSHA256
				},
				"operation": func(b *RebootCheckpointDeletedOwnerBinding) { b.CleanupOperationID = b.OwnerOperationID },
			} {
				b := f.binding()
				change(&b)
				if RebootCheckpointDeletedOwnerBound(g, b) {
					t.Fatal("foreign binding registered:", name)
				}
			}
			m := f.suspended.Manifest
			receipt := f.rel("checkpoint-artifacts/" + m.CheckpointID + ".collected.json")
			n, ok := inventoryNode(g, receipt)
			if !ok || n.Kind != "collection" || n.Manifest == nil || !n.Manifest.Equal(m) {
				t.Fatal("collected manifest not registered")
			}
			if !inventoryHasEdge(g, "command_parent", completed, receipt) || !inventoryHasEdge(g, "manifest_parent", receipt, f.rel("persistent-checkpoints/"+m.Source.SuspendOperationID+".suspended.json")) {
				t.Fatal("pin not bound to the delete")
			}
			if f.abort != nil {
				aborted := f.rel("persistent-checkpoints/" + f.abort.Command.Resume.Identity.OperationID + ".aborted.json")
				if !inventoryHasEdge(g, "command_parent", f.rel("checkpoint-artifacts/"+m.CheckpointID+".collection-intent.json"), aborted) {
					t.Fatal("aborted pin not bound to its abort")
				}
				var stored checkpoint.CollectionReceipt
				raw, e := os.ReadFile(filepath.Join(f.base(), "checkpoint-artifacts", m.CheckpointID+".collected.json"))
				if e != nil || json.Unmarshal(raw, &stored) != nil || (stored.Integrity != nil) != (f.abort.Command.Refusal.Integrity != nil) {
					t.Fatal("pin receipt integrity marking", e)
				}
			}
			// The published records the control plane binds (CKP-102 CD1
			// cross-package digest test): with SHAPEBOX_C102_FIXTURE set,
			// print the writer's exact bytes for internal/machines/testdata.
			if os.Getenv("SHAPEBOX_C102_FIXTURE") != "" {
				for _, name := range []string{"intent.json", "completed.json"} {
					raw, e := os.ReadFile(filepath.Join(f.base(), checkpointCleanupFamily, name))
					if e != nil {
						t.Fatal(e)
					}
					t.Logf("C102-FIXTURE %s %s %s", variant, name, base64.StdEncoding.EncodeToString(raw))
				}
			}
		})
	}
}

// rewriteDeletionRecords replaces intent.json and completed.json with the
// canonical records of a changed command, consistently: the receipt stays
// valid for its own command, so only the binding rules can refuse.
func rewriteDeletionRecords(t *testing.T, f checkpointDeletedInventory, change func(*CheckpointCleanupCommand, *CheckpointCleanupResult)) {
	t.Helper()
	c, z := f.command, f.result
	c.Checkpoints = append([]CheckpointPin(nil), c.Checkpoints...)
	change(&c, &z)
	z.Command = c
	if !c.Valid() || !z.ValidFor(c) {
		t.Fatal("forged records invalid")
	}
	for name, value := range map[string]any{"intent.json": c, "completed.json": z} {
		raw, e := json.Marshal(value)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(f.base(), checkpointCleanupFamily, name), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
}

// rewriteStoreRecord rewrites a canonical store record (trailing newline).
func rewriteStoreRecord(t *testing.T, path string, out any, change func()) {
	t.Helper()
	raw, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(raw, out) != nil {
		t.Fatal("store record", e)
	}
	change()
	raw, e = json.Marshal(out)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, append(raw, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
}

// TestRebootInventoryRefusesCheckpointDeletedOwnerShapes changes one fact of
// a writer-built closure at a time (design §3.5). Each must fail closed with
// its typed reason.
func TestRebootInventoryRefusesCheckpointDeletedOwnerShapes(t *testing.T) {
	family := func(f checkpointDeletedInventory, name string) string {
		return filepath.Join(f.base(), checkpointCleanupFamily, name)
	}
	mkdir := func(t *testing.T, path string) {
		t.Helper()
		if e := os.MkdirAll(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	remove := func(t *testing.T, path string) {
		t.Helper()
		if e := os.Remove(path); e != nil {
			t.Fatal(e)
		}
	}
	cases := []struct {
		name, variant, reason string
		change                func(t *testing.T, f checkpointDeletedInventory)
	}{
		{"intent only", "suspended", RecoveryRefusalUnfinishedCheckpointDeletion, func(t *testing.T, f checkpointDeletedInventory) { remove(t, family(f, "completed.json")) }},
		{"empty family", "suspended", RecoveryRefusalUnfinishedCheckpointDeletion, func(t *testing.T, f checkpointDeletedInventory) {
			remove(t, family(f, "completed.json"))
			remove(t, family(f, "intent.json"))
		}},
		{"completed without intent", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) { remove(t, family(f, "intent.json")) }},
		{"torn receipt", "suspended", RecoveryRefusalUnfinishedCheckpointDeletion, func(t *testing.T, f checkpointDeletedInventory) {
			if e := os.Truncate(family(f, "completed.json"), 0); e != nil {
				t.Fatal(e)
			}
		}},
		{"noncanonical intent", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			raw, _ := json.MarshalIndent(f.command, "", " ")
			if e := os.WriteFile(family(f, "intent.json"), raw, 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"foreign entry", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			inventoryJSON(t, f.base(), checkpointCleanupFamily+"/extra.json", f.command)
		}},
		{"nested entry", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) { mkdir(t, family(f, "nested")) }},
		{"record mode", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			if e := os.Chmod(family(f, "completed.json"), 0640); e != nil {
				t.Fatal(e)
			}
		}},
		{"intent of another delete", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			c := f.command
			c.OperationID = strings.Repeat("6", 32)
			inventoryJSON(t, f.base(), checkpointCleanupFamily+"/intent.json", c)
		}},
		{"forged generation", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			rewriteDeletionRecords(t, f, func(c *CheckpointCleanupCommand, _ *CheckpointCleanupResult) {
				c.NodeGenerationSHA256 = strings.Repeat("6", 64)
			})
		}},
		{"forged node", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			rewriteDeletionRecords(t, f, func(c *CheckpointCleanupCommand, _ *CheckpointCleanupResult) { c.NodeID = "node-z" })
		}},
		{"forged machine", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			rewriteDeletionRecords(t, f, func(c *CheckpointCleanupCommand, _ *CheckpointCleanupResult) { c.MachineID = strings.Repeat("6", 32) })
		}},
		{"unauthorized extra pin", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			rewriteDeletionRecords(t, f, func(c *CheckpointCleanupCommand, _ *CheckpointCleanupResult) {
				c.Checkpoints = append(c.Checkpoints, CheckpointPin{CheckpointID: strings.Repeat("1", 32), ManifestSHA256: strings.Repeat("1", 64)})
				sort.Slice(c.Checkpoints, func(i, j int) bool { return c.Checkpoints[i].CheckpointID < c.Checkpoints[j].CheckpointID })
			})
		}},
		{"command abort evidence differs", checkpoint.MemoryFileName, RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			rewriteDeletionRecords(t, f, func(c *CheckpointCleanupCommand, _ *CheckpointCleanupResult) {
				a := *c.Abort
				evidence := *a.Command.Refusal.Integrity
				evidence.State.ObservedSHA256 = strings.Repeat("6", 64)
				a.Command.Refusal.Integrity = &evidence
				a.FenceSHA256 = a.Command.FenceSHA256()
				c.Abort = &a
			})
		}},
		{"command drops the abort", checkpoint.MemoryFileName, RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			rewriteDeletionRecords(t, f, func(c *CheckpointCleanupCommand, _ *CheckpointCleanupResult) { c.Abort = nil })
		}},
		{"integrity receipt forged", checkpoint.MemoryFileName, RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			var r checkpoint.CollectionReceipt
			rewriteStoreRecord(t, filepath.Join(f.base(), "checkpoint-artifacts", f.id()+".collected.json"), &r, func() {
				evidence := *r.Integrity
				evidence.Memory.ObservedSHA256 = strings.Repeat("6", 64)
				r.Integrity = &evidence
			})
		}},
		{"plain pin receipt marked", "incompatible", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			var r checkpoint.CollectionReceipt
			rewriteStoreRecord(t, filepath.Join(f.base(), "checkpoint-artifacts", f.id()+".collected.json"), &r, func() { r.Integrity = &checkpoint.DiskRecoveryEvidence{} })
		}},
		{"pin receipt ownership differs", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			var r checkpoint.CollectionReceipt
			rewriteStoreRecord(t, filepath.Join(f.base(), "checkpoint-artifacts", f.id()+".collected.json"), &r, func() { r.Ownership.Revision++ })
		}},
		{"collection intent missing", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			remove(t, filepath.Join(f.base(), "checkpoint-artifacts", f.id()+".collection-intent.json"))
		}},
		{"capture plan missing", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			remove(t, filepath.Join(f.base(), "checkpoint-cleanup-files", snapshotHash("checkpoint-captures/"+f.id())+".json"))
		}},
		{"runtime remains", "suspended", RecoveryRefusalCheckpointDeletedOwnerStorageRemains, func(t *testing.T, f checkpointDeletedInventory) {
			mkdir(t, filepath.Join(f.base(), "persistent-disks", f.owner()))
		}},
		{"capture remains", "suspended", RecoveryRefusalCheckpointDeletedOwnerStorageRemains, func(t *testing.T, f checkpointDeletedInventory) {
			mkdir(t, filepath.Join(f.base(), "checkpoint-captures", f.id()))
		}},
		{"payload directory remains", checkpoint.StateFileName, RecoveryRefusalCheckpointDeletedOwnerStorageRemains, func(t *testing.T, f checkpointDeletedInventory) {
			mkdir(t, filepath.Join(f.base(), "checkpoint-artifacts", f.id()))
		}},
		{"machine delete beside", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			mkdir(t, filepath.Join(f.base(), persistentDeletionFamily))
		}},
		{"ordinary cleanup beside", "suspended", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T, f checkpointDeletedInventory) {
			mkdir(t, filepath.Join(f.base(), ordinaryCleanupFamily))
		}},
		{"restricted network history", "suspended", RecoveryRefusalCheckpointDeletedOwnerHistory, func(t *testing.T, f checkpointDeletedInventory) {
			mkdir(t, filepath.Join(f.base(), checkpointNetworkFamily))
		}},
		{"resume retirement history", "suspended", RecoveryRefusalCheckpointDeletedOwnerHistory, func(t *testing.T, f checkpointDeletedInventory) {
			inventoryJSON(t, f.base(), "persistent-checkpoints/"+strings.Repeat("6", 32)+".resume-retired.json", f.command)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newCheckpointDeletedInventory(t, c.variant)
			c.change(t, f)
			requireAbortInventoryRefusal(t, f.q, c.reason)
		})
	}
}

// Build the signed V2 execution once per attempt, before installing any
// durability hooks. Only collection of the completed D1 owner is under test.
func rebootCheckpointDeletedCollectionFixture(t *testing.T, f checkpointDeletedInventory) rebootCollectionFixture {
	t.Helper()
	q := f.q
	if f.owner() != collectionOwner {
		t.Fatal("fixture owner differs from the collection selection")
	}
	g, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	current := q.OldGeneration
	current.BootID = "11234567-89ab-cdef-0123-456789abcdef"
	observation := GenerationObservation{Version: 1, Scope: "generation_observation", Generation: current, SHA256: current.hash()}
	project, machine := q.Owners[0].ProjectID, q.Owners[0].MachineID
	_, owners, operations := collectionSelected(g, project, machine)
	registration := RecoveryRootRegistration{Version: 1, RegistrationID: strings.Repeat("3", 32), NodeID: q.NodeID, OldGeneration: q.OldGeneration, CurrentGeneration: current, OldGenerationSHA256: q.OldGeneration.hash(), CurrentGenerationSHA256: current.hash(), Root: q.Root, RootDescriptorSHA256: q.Root.SHA256(), GraphSHA256: g.SHA256(), IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(q.Root.AllowedParent.Path, "recovery-state")
	if e = os.Mkdir(state, 0700); e != nil {
		t.Fatal(e)
	}
	identity, e := RecoveryRegistryIdentity(state)
	if e != nil {
		t.Fatal(e)
	}
	policy := RebootRecoveryPolicy{StateDirectory: state, StateDirectoryIdentity: identity, NodeID: q.NodeID, PublicKey: signer.PublicKey(), AllowedParents: []string{q.Root.AllowedParent.Path}}
	binding := f.binding()
	c := RebootCollectionCommand{Version: 2, OperationID: strings.Repeat("4", 32), ProjectID: project, MachineID: machine, SelectedOwnerIDs: owners, SelectedOperationIDs: operations, OwnerSubgraphSHA256: RebootCollectionOwnerSubgraphSHA256(g, project, machine), Registration: registration, RegistrationSHA256: registration.SHA256(), Reservations: RebootCollectionReservations{Checkpoints: []RebootCollectionCheckpointHold{}, ResumeCopies: []RebootCollectionCopyHold{}}, IssuedAt: now, StorageLossAcknowledged: true, CheckpointDeletedOwner: &binding}
	if !c.ValidFor(g) {
		t.Fatal("invalid checkpoint-deleted collection command")
	}
	authority := RebootCollectionAuthority{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256For(g)}
	grant, e := signer.SignCheckpoint(executiongrant.RebootCollectionScope, authority.SHA256(), q.NodeID, current.hash(), c.OperationID, now, now.Add(executiongrant.RebootCollectionMaxLifetime))
	if e != nil {
		t.Fatal(e)
	}
	in := RebootCollectionExecution{Command: c, Graph: g, Authority: authority, Grant: grant}
	if !in.Valid() {
		t.Fatal("invalid checkpoint-deleted execution")
	}
	return rebootCollectionFixture{Policy: policy, Execution: in, Observation: observation, Request: q, Proc: "/proc", PrivateKey: key}
}

func hjRebootCollectionCheckpointDeleted(t *testing.T) *hjFixture {
	f := newCheckpointDeletedInventory(t, checkpoint.MemoryFileName)
	return hjRebootCollectionFrom(t, rebootCheckpointDeletedCollectionFixture(t, f))
}

// TestRebootCollectionRemovesCheckpointDeletedOwner registers a root holding
// a checkpoint-deleted owner (the D1 integrity case, owner decision Q1 (a))
// and runs the real typed collection executor with CheckpointDeletedOwner
// authority (design §5, CD2): it creates the root fence, removes exactly the
// owner's records, routes and directory, and replays its receipt.
func TestRebootCollectionRemovesCheckpointDeletedOwner(t *testing.T) {
	f := newCheckpointDeletedInventory(t, checkpoint.MemoryFileName)
	run := rebootCheckpointDeletedCollectionFixture(t, f)
	q, policy := run.Request, run.Policy
	c, g := run.Execution.Command, run.Execution.Graph
	binding := f.binding()
	// Exactly one variant, never a hold, never a version 1 or 3 carrier.
	for name, change := range map[string]func(*RebootCollectionCommand){
		"second variant": func(c *RebootCollectionCommand) {
			c.DeletedOwner = &RebootDeletedOwnerBinding{OwnerOperationID: binding.OwnerOperationID, HeadOperationID: binding.StartOperationID, DeleteOperationID: binding.CleanupOperationID, CommandSHA256: binding.CommandSHA256, ReceiptSHA256: binding.ResultSHA256}
		},
		"hold":      func(c *RebootCollectionCommand) { c.Reservations.MachineDiskMiB = 1 },
		"version 1": func(c *RebootCollectionCommand) { c.Version = 1 },
		"foreign digest": func(c *RebootCollectionCommand) {
			b := binding
			b.ResultSHA256 = b.CommandSHA256
			c.CheckpointDeletedOwner = &b
		},
		"operation alias": func(c *RebootCollectionCommand) { c.OperationID = binding.CleanupOperationID },
		"anchor alias":    func(c *RebootCollectionCommand) { c.OperationID = binding.CheckpointID },
	} {
		bad := c
		change(&bad)
		if bad.ValidFor(g) {
			t.Fatal("collection command accepted:", name)
		}
	}
	result, e := run.run(nil)
	if e != nil {
		t.Fatal("collect", e)
	}
	// assertCollected without a peer: the root holds this owner only.
	if !result.ValidFor(c, g) {
		t.Fatal("invalid collection receipt")
	}
	for _, name := range []string{"fleet/" + f.owner(), "fleet/" + f.owner() + ".json", rebootCollectionQuarantineName(c.OperationID)} {
		if _, e := os.Lstat(filepath.Join(run.root(), name)); !os.IsNotExist(e) {
			t.Fatal("collected object remains", name, e)
		}
	}
	files, selected := 0, 0
	for _, r := range result.Resources {
		if r.Type == "file" {
			files++
		}
	}
	for _, n := range g.Nodes {
		if n.OwnerOperationID == f.owner() {
			selected++
		}
	}
	if files != selected || result.RemovedBytes <= 0 {
		t.Fatal("receipt does not cover the exact registered files", files, selected)
	}
	if recoveryAdmissionFence(WithRecoveryState(q.FleetProfile, policy.StateDirectory, policy.StateDirectoryIdentity)) == nil {
		t.Fatal("collection reopened ordinary admission")
	}
	for _, route := range c.SelectedOperationIDs {
		if _, e := os.Lstat(filepath.Join(run.root(), "fleet", route+".json")); !os.IsNotExist(e) {
			t.Fatal("route remains", route, e)
		}
	}
	again, e := run.run(nil)
	if e != nil || again.CommandSHA256 != result.CommandSHA256 || again.IntentSHA256 != result.IntentSHA256 {
		t.Fatal("receipt replay differs", e)
	}
}
