//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The two multi-cycle shapes the checkpoint-deleted owner adapter composes
// beyond a single pin (CKP-102 CD1, design §3.3): a checkpoint consumed by a
// resume whose runtime a later suspend ended (bindCheckpointDeletionPin's
// ownership.Resume branch and the resumed runtime's backing plan), and the
// same history after a typed checkpoint collection already collected the
// consumed checkpoint (the pin stays that adapter's; its plans are skipped
// as used). Both are built with the real store, the real typed-collection
// sequence and the real delete writer (CleanupCheckpoint).

// checkpointDeletedMultiCycle is a checkpoint-deleted owner whose delete
// pinned target (consumed by resumed) and successor (resumed's suspend).
type checkpointDeletedMultiCycle struct {
	checkpointDeletedInventory
	resumed   ResumeResult
	successor SuspendResult
	collected bool
}

func newCheckpointDeletedMultiCycle(t *testing.T, collected bool) checkpointDeletedMultiCycle {
	t.Helper()
	f, fleet := prepareCheckpointDeletedMultiCycle(t, collected)
	f.result = runCheckpointDelete(t, fleet, f.command)
	return f
}

func prepareCheckpointDeletedMultiCycle(t *testing.T, collected bool) (checkpointDeletedMultiCycle, *PersistentFleet) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the checkpoint delete removes root-owned captures")
	}
	q, target, resumed, payload := inventoryWarmFixture(t)
	var successor SuspendResult
	if collected {
		successor = inventoryCollectConsumed(t, q, target, resumed, payload, strings.Repeat("5", 32), nil).Command.Successor
	} else {
		successor = inventoryResuspendConsumed(t, q, target, resumed)
	}
	f := checkpointDeletedMultiCycle{checkpointDeletedInventory: checkpointDeletedInventory{q: q, suspended: target}, resumed: resumed, successor: successor, collected: collected}
	if !collected {
		stageCheckpointCapture(t, f.base(), target.Manifest)
	}
	stageCheckpointCapture(t, f.base(), successor.Manifest)
	src := target.Command.Source
	pins := []CheckpointPin{{CheckpointID: target.Manifest.CheckpointID, ManifestSHA256: target.Manifest.SHA256()}, {CheckpointID: successor.Manifest.CheckpointID, ManifestSHA256: successor.Manifest.SHA256()}}
	sort.Slice(pins, func(i, j int) bool { return pins[i].CheckpointID < pins[j].CheckpointID })
	// The delete starts from the latest runtime: the resumed one the
	// successor's suspend ended.
	f.command = CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("7", 32), MachineID: src.MachineID, NodeID: q.NodeID, NodeGenerationSHA256: q.OldGeneration.hash(), StartOperationID: resumed.Command.Identity.OperationID, StartCommandSHA256: resumed.Command.SHA256(), DiskOwnerOperationID: src.DiskOwnerOperationID, ProfileSHA256: src.ProfileSHA256, Checkpoints: pins}
	fleet := &PersistentFleet{ctx: context.Background(), p: q.FleetProfile, dir: filepath.Join(q.FleetProfile.Workspace, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{}}
	return f, fleet
}

// TestRebootInventoryAcceptsMultiCycleCheckpointDeletedOwner: both shapes
// are accepted read-only, every pin is bound to the delete or (collected) to
// its typed collection, and one changed fact at a time refuses.
func TestRebootInventoryAcceptsMultiCycleCheckpointDeletedOwner(t *testing.T) {
	for _, collected := range []bool{false, true} {
		name := "resumed-and-resuspended"
		if collected {
			name = "collected-before-delete"
		}
		t.Run(name, func(t *testing.T) {
			f := newCheckpointDeletedMultiCycle(t, collected)
			ctx := context.Background()
			before := inventoryTree(t, f.q.Root.AllowedParent.Path)
			g, e := InspectRecoveryInventory(ctx, f.q)
			if e != nil {
				t.Fatal("multi-cycle checkpoint-deleted owner refused", e)
			}
			if again, e := InspectRecoveryInventory(ctx, f.q); e != nil || again.SHA256() != g.SHA256() {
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
			b := f.binding()
			if !RebootCheckpointDeletedOwnerBound(g, b) {
				t.Fatal("control-plane binding not registered")
			}
			completed := f.rel(checkpointCleanupFamily + "/completed.json")
			resumeID := f.resumed.Command.Identity.OperationID
			target, successor := f.suspended.Manifest, f.successor.Manifest
			for _, m := range []struct {
				id, suspend string
			}{{target.CheckpointID, target.Source.SuspendOperationID}, {successor.CheckpointID, successor.Source.SuspendOperationID}} {
				receipt := f.rel("checkpoint-artifacts/" + m.id + ".collected.json")
				if n, ok := inventoryNode(g, receipt); !ok || n.Kind != "collection" || n.Manifest == nil || n.Manifest.CheckpointID != m.id {
					t.Fatal("pin receipt not registered", m.id)
				}
				// A pin a typed collection collected earlier stays that
				// adapter's; every other pin is bound to the delete.
				byDelete := !(collected && m.id == target.CheckpointID)
				if inventoryHasEdge(g, "command_parent", completed, receipt) != byDelete {
					t.Fatal("pin bound to the wrong authority", m.id, byDelete)
				}
			}
			ownership := f.rel("checkpoint-artifacts/" + target.CheckpointID + ".ownership.json")
			if !collected && !inventoryHasEdge(g, "command_parent", ownership, f.rel("persistent-checkpoints/"+resumeID+".resumed.json")) {
				t.Fatal("consumed pin not bound to its consumer")
			}
			backing := f.rel("checkpoint-cleanup-files/" + snapshotHash("persistent-disks/"+resumeID+"/jails/firecracker/"+resumeID+"/root") + ".json")
			if _, ok := inventoryNode(g, backing); !ok {
				t.Fatal("resumed runtime's backing plan not registered")
			}
			if inventoryHasEdge(g, "command_parent", completed, backing) == collected {
				t.Fatal("backing plan bound to the wrong authority")
			}

			// One changed fact at a time; each refuses, and the restored
			// tree is accepted again.
			type mutation struct {
				name, reason string
				change       func(t *testing.T)
			}
			park := func(rel string) func(t *testing.T) {
				return func(t *testing.T) {
					full := filepath.Join(f.q.FleetProfile.Workspace, rel)
					if e := os.Rename(full, full+".parked"); e != nil {
						t.Fatal(e)
					}
				}
			}
			mutations := []mutation{
				{"resume exit missing", "", park(f.rel("persistent-checkpoints/" + resumeID + ".resume-exited.json"))},
				{"backing plan missing", "", park(backing)},
				{"command drops the successor pin", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T) {
					rewriteDeletionRecords(t, f.checkpointDeletedInventory, func(c *CheckpointCleanupCommand, _ *CheckpointCleanupResult) {
						var kept []CheckpointPin
						for _, pin := range c.Checkpoints {
							if pin.CheckpointID != successor.CheckpointID {
								kept = append(kept, pin)
							}
						}
						c.Checkpoints = kept
					})
				}},
				{"command starts from the first runtime", RecoveryRefusalCheckpointDeletionRecord, func(t *testing.T) {
					rewriteDeletionRecords(t, f.checkpointDeletedInventory, func(c *CheckpointCleanupCommand, z *CheckpointCleanupResult) {
						c.StartOperationID = target.Source.StartOperationID
						c.StartCommandSHA256 = target.Source.StartCommandSHA256
						z.Deleted.OriginalOperationID, z.Deleted.CommandSHA256 = c.StartOperationID, c.StartCommandSHA256
					})
				}},
			}
			if collected {
				mutations = append(mutations, mutation{"typed collection receipt missing", "", park(f.rel("checkpoint-collections/" + target.CheckpointID + ".completed.json"))})
			} else {
				mutations = append(mutations, mutation{"consumed pin collection receipt missing", RecoveryRefusalCheckpointDeletionRecord, park(f.rel("checkpoint-artifacts/" + target.CheckpointID + ".collected.json"))})
			}
			for _, m := range mutations {
				t.Run(m.name, func(t *testing.T) {
					saved := map[string][]byte{}
					if e := filepath.Walk(f.base(), func(name string, info os.FileInfo, e error) error {
						if e != nil || !info.Mode().IsRegular() || !strings.HasSuffix(name, ".json") {
							return e
						}
						raw, e := os.ReadFile(name)
						saved[name] = raw
						return e
					}); e != nil {
						t.Fatal(e)
					}
					defer func() {
						for name, raw := range saved {
							os.Remove(name + ".parked")
							if e := os.WriteFile(name, raw, 0600); e != nil {
								t.Fatal(e)
							}
						}
						if _, e := InspectRecoveryInventory(ctx, f.q); e != nil {
							t.Fatal("restored tree refused", e)
						}
					}()
					m.change(t)
					if m.reason != "" {
						requireAbortInventoryRefusal(t, f.q, m.reason)
					} else if _, e := InspectRecoveryInventory(ctx, f.q); e == nil {
						t.Fatal("changed multi-cycle closure accepted")
					}
				})
			}
		})
	}
}
