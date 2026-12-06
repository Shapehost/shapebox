//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// settledAbortRecords returns the abort command and receipt an S3 abort of
// suspend s writes after an R1 observation of the live source runtime: the
// guest was paused, the two jail outputs were removed and the guest resumed.
func settledAbortRecords(t *testing.T, s SuspendCommand, runtime checkpoint.RuntimeIdentity) (SuspendAbortCommand, SuspendAbortResult) {
	t.Helper()
	now := time.Now().UTC()
	if !now.After(s.IssuedAt) {
		now = s.IssuedAt.Add(time.Second)
	}
	q := SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("7", 32), Suspend: s, IssuedAt: now, ExpiresAt: now.Add(SuspendRecoveryProbeWindow)}
	residue := []SuspendResidueObject{{Name: "jail/checkpoint-" + s.CheckpointID + "-memory.bin", Device: 1, Inode: 10, Bytes: 1 << 20}, {Name: "jail/checkpoint-" + s.CheckpointID + "-state.bin", Device: 1, Inode: 11, Bytes: 14749}}
	o := SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: SuspendResiduePausedUnpublished, Runtime: &runtime, VMState: "Paused", Residue: residue, ObservedAt: now}
	c := SuspendAbortCommand{Version: 1, OperationID: abortOperationID, Observation: o, IssuedAt: now}
	// The abort operation is a new operation: never one the suspend names
	// (the transition fixtures use abortOperationID's digits for a launch).
	for _, id := range []string{abortOperationID, strings.Repeat("2", 32), strings.Repeat("1", 32)} {
		c.OperationID = id
		if c.Valid() {
			break
		}
	}
	r := SuspendAbortResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Class: SuspendResiduePausedUnpublished, Runtime: runtime, Removed: residue, ResumeSentAt: &now, ClockSync: SuspendAbortClockSynced, CompletedAt: now}
	if !s.Valid() || !c.Valid() || !r.ValidFor(c) {
		t.Fatal("settled abort fixture")
	}
	return c, r
}

// inventorySettledOwner is an inventory root whose one owner had a suspend
// fail after its intent and aborted back to running before the reboot: the
// owner's start is the source, and persistent-checkpoints holds the settled
// triple. The capture staging and store roots the failed suspend created are
// empty.
type inventorySettledOwner struct {
	q       RecoveryInventoryRequest
	owner   string
	suspend SuspendCommand
	abort   SuspendAbortCommand
	receipt SuspendAbortResult
}

func (f inventorySettledOwner) journal(suffix string) string {
	return "fleet/" + f.owner + "/persistent-checkpoints/" + f.suspend.Source.SuspendOperationID + suffix
}

// inventorySettledSuspend binds a suspend of start to the inventory request
// exactly as inventoryCheckpointFixtureClaim binds its source.
func inventorySettledSuspend(q RecoveryInventoryRequest, owner, suspendOp, checkpointID string, start PersistentOwnership) SuspendCommand {
	s, _, _ := checkpointCommandFixture()
	s.CheckpointID = checkpointID
	s.Source.StartOperationID = start.OperationID
	s.Source.DiskOwnerOperationID = owner
	s.Source.SuspendOperationID = suspendOp
	s.Source.ProjectID = q.Owners[0].ProjectID
	s.Source.MachineID = q.Owners[0].MachineID
	s.Source.NodeID = q.NodeID
	s.Source.NodeGenerationSHA256 = q.OldGeneration.hash()
	s.Source.ProfileSHA256 = start.ProfileSHA256
	s.Source.StartCommandSHA256 = start.CommandSHA256
	s.Source.FirecrackerSHA256 = q.FleetProfile.Firecracker.SHA256
	s.Source.JailerSHA256 = q.FleetProfile.Jailer.SHA256
	s.Source.KernelSHA256 = q.FleetProfile.Kernel.SHA256
	s.Source.RootFSSHA256 = q.FleetProfile.RootFS.SHA256
	s.Source.DataDiskSHA256 = q.FleetProfile.DataDisk.SHA256
	s.Source.InitrdSHA256 = q.FleetProfile.Initrd.SHA256
	s.Compatibility.HostBootID = q.OldGeneration.BootID
	s.IssuedAt = start.PreparedAtUTC.Add(time.Minute)
	return s
}

// inventorySourceRuntime is the exact runtime identity of the fixture's
// prepared and launched start (inventoryFixture's launch record).
func inventorySourceRuntime(q RecoveryInventoryRequest, p PersistentOwnership) checkpoint.RuntimeIdentity {
	r := checkpointRuntimeFixture(p.OperationID, p.CommandSHA256, q.OldGeneration.BootID)
	r.PID = 2000000101
	r.StartTicks = 1001
	r.CgroupDevice = p.Cgroup.Device
	r.CgroupInode = p.Cgroup.Inode
	return r
}

func newInventorySettledOwner(t *testing.T) inventorySettledOwner {
	t.Helper()
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	prepared := add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	s := inventorySettledSuspend(q, owner, strings.Repeat("8", 32), strings.Repeat("4", 32), prepared)
	c, r := settledAbortRecords(t, s, inventorySourceRuntime(q, prepared))
	f := inventorySettledOwner{q: q, owner: owner, suspend: s, abort: c, receipt: r}
	root := q.FleetProfile.Workspace
	inventoryJSON(t, root, f.journal(suspendIntentSuffix), s)
	inventoryJSON(t, root, f.journal(suspendAbortIntentSuffix), c)
	inventoryJSON(t, root, f.journal(suspendAbortReceiptSuffix), r)
	for _, name := range []string{"checkpoint-captures", "checkpoint-artifacts"} {
		if e := os.Mkdir(filepath.Join(root, "fleet", owner, name), 0700); e != nil {
			t.Fatal(e)
		}
	}
	return f
}

func requireInventoryEdge(t *testing.T, g RecoveryGraph, from, to string) {
	t.Helper()
	for _, e := range g.Edges {
		if e.Kind == "command_parent" && e.From == from && e.To == to {
			return
		}
	}
	t.Fatalf("no edge %s -> %s", from, to)
}

// TestRebootInventoryAcceptsSettledSuspendAbort: the settled triple is a
// typed member, bound to the source's route, preparation and launch; the
// owner is the ordinary owner that was running at the reboot.
func TestRebootInventoryAcceptsSettledSuspendAbort(t *testing.T) {
	f := newInventorySettledOwner(t)
	g, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil || !g.Valid() {
		t.Fatal("settled abort refused", e)
	}
	for suffix, kind := range map[string]string{suspendIntentSuffix: "intent", suspendAbortIntentSuffix: "intent", suspendAbortReceiptSuffix: "result"} {
		n, ok := inventoryNode(g, f.journal(suffix))
		if !ok || n.Kind != kind || n.OwnerOperationID != f.owner {
			t.Fatalf("%s node %+v", suffix, n)
		}
	}
	requireInventoryEdge(t, g, f.journal(suspendIntentSuffix), "fleet/"+f.owner+".json")
	requireInventoryEdge(t, g, f.journal(suspendAbortIntentSuffix), f.journal(suspendIntentSuffix))
	requireInventoryEdge(t, g, f.journal(suspendAbortReceiptSuffix), f.journal(suspendAbortIntentSuffix))
	again, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil || again.SHA256() != g.SHA256() {
		t.Fatal("read-only replay differs", e)
	}
	// Two settled aborts of the same source are both members.
	root := f.q.FleetProfile.Workspace
	second := f.suspend
	second.Source.SuspendOperationID = strings.Repeat("6", 32)
	second.CheckpointID = strings.Repeat("3", 32)
	c, r := settledAbortRecords(t, second, f.receipt.Runtime)
	base := "fleet/" + f.owner + "/persistent-checkpoints/" + second.Source.SuspendOperationID
	inventoryJSON(t, root, base+suspendIntentSuffix, second)
	inventoryJSON(t, root, base+suspendAbortIntentSuffix, c)
	inventoryJSON(t, root, base+suspendAbortReceiptSuffix, r)
	if _, e = InspectRecoveryInventory(context.Background(), f.q); e != nil {
		t.Fatal("two settled aborts", e)
	}
}

// TestRebootInventoryRefusesUnsettledSuspend: every shape that is not the
// executor's settled closure refuses with a typed reason; an unsettled
// suspend names its intent.
func TestRebootInventoryRefusesUnsettledSuspend(t *testing.T) {
	type tc struct {
		mutate func(*testing.T, inventorySettledOwner)
		reason string
		path   func(inventorySettledOwner) string
	}
	intentPath := func(f inventorySettledOwner) string { return f.journal(suspendIntentSuffix) }
	remove := func(suffix string) func(*testing.T, inventorySettledOwner) {
		return func(t *testing.T, f inventorySettledOwner) {
			if e := os.Remove(filepath.Join(f.q.FleetProfile.Workspace, f.journal(suffix))); e != nil {
				t.Fatal(e)
			}
		}
	}
	write := func(path func(inventorySettledOwner) string, value func(inventorySettledOwner) any) func(*testing.T, inventorySettledOwner) {
		return func(t *testing.T, f inventorySettledOwner) {
			inventoryJSON(t, f.q.FleetProfile.Workspace, path(f), value(f))
		}
	}
	other := func(t *testing.T, f inventorySettledOwner, change func(*SuspendCommand)) {
		s := f.suspend
		change(&s)
		c, r := settledAbortRecords(t, s, f.receipt.Runtime)
		root := f.q.FleetProfile.Workspace
		inventoryJSON(t, root, f.journal(suspendAbortIntentSuffix), c)
		inventoryJSON(t, root, f.journal(suspendAbortReceiptSuffix), r)
	}
	for name, c := range map[string]tc{
		// R4 after the reboot: the intent alone, or the abort stopped
		// before its receipt.
		"intent alone": {func(t *testing.T, f inventorySettledOwner) {
			remove(suspendAbortReceiptSuffix)(t, f)
			remove(suspendAbortIntentSuffix)(t, f)
		}, RecoveryRefusalSuspendUnsettled, intentPath},
		"abort without receipt": {remove(suspendAbortReceiptSuffix), RecoveryRefusalSuspendUnsettled, intentPath},
		"receipt without abort": {remove(suspendAbortIntentSuffix), RecoveryRefusalSuspendAbortBinding, nil},
		"abort without intent": {remove(suspendIntentSuffix), RecoveryRefusalSuspendAbortBinding, func(f inventorySettledOwner) string {
			return f.journal(suspendAbortIntentSuffix)
		}},
		// The abort embeds another suspend under this suspend's name.
		"abort of another checkpoint": {func(t *testing.T, f inventorySettledOwner) {
			other(t, f, func(s *SuspendCommand) { s.CheckpointID = strings.Repeat("2", 32) })
		}, RecoveryRefusalSuspendAbortBinding, nil},
		"receipt of another abort": {func(t *testing.T, f inventorySettledOwner) {
			s := f.suspend
			c, r := settledAbortRecords(t, s, f.receipt.Runtime)
			c.OperationID = strings.Repeat("1", 32)
			r.Command, r.CommandSHA256 = c, c.SHA256()
			inventoryJSON(t, f.q.FleetProfile.Workspace, f.journal(suspendAbortReceiptSuffix), r)
		}, RecoveryRefusalSuspendAbortBinding, nil},
		// A record filed under another suspend's name is not that
		// suspend's record.
		"receipt under another suspend's name": {func(t *testing.T, f inventorySettledOwner) {
			from := filepath.Join(f.q.FleetProfile.Workspace, f.journal(suspendAbortReceiptSuffix))
			if e := os.Rename(from, filepath.Join(filepath.Dir(from), strings.Repeat("6", 32)+suspendAbortReceiptSuffix)); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalSuspendAbortRecord, nil},
		"abort under another suspend's name": {func(t *testing.T, f inventorySettledOwner) {
			from := filepath.Join(f.q.FleetProfile.Workspace, f.journal(suspendAbortIntentSuffix))
			if e := os.Rename(from, filepath.Join(filepath.Dir(from), strings.Repeat("6", 32)+suspendAbortIntentSuffix)); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalSuspendAbortRecord, nil},
		"tampered receipt": {write(func(f inventorySettledOwner) string { return f.journal(suspendAbortReceiptSuffix) }, func(f inventorySettledOwner) any {
			r := f.receipt
			r.ClockSync = SuspendAbortClockNotNeeded
			return r
		}), RecoveryRefusalSuspendAbortRecord, nil},
		"receipt runtime of another process": {func(t *testing.T, f inventorySettledOwner) {
			runtime := f.receipt.Runtime
			runtime.PID++
			c, r := settledAbortRecords(t, f.suspend, runtime)
			inventoryJSON(t, f.q.FleetProfile.Workspace, f.journal(suspendAbortIntentSuffix), c)
			inventoryJSON(t, f.q.FleetProfile.Workspace, f.journal(suspendAbortReceiptSuffix), r)
		}, RecoveryRefusalSuspendAbortBinding, nil},
		"store entry for the checkpoint": {func(t *testing.T, f inventorySettledOwner) {
			inventoryJSON(t, f.q.FleetProfile.Workspace, "fleet/"+f.owner+"/checkpoint-artifacts/"+f.suspend.CheckpointID+".provenance.json", map[string]int{"version": 1})
		}, RecoveryRefusalSuspendAbortBinding, nil},
		"store stage directory": {func(t *testing.T, f inventorySettledOwner) {
			if e := os.Mkdir(filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.owner, "checkpoint-artifacts", f.suspend.CheckpointID), 0700); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalSuspendAbortBinding, nil},
		"capture staging remains": {func(t *testing.T, f inventorySettledOwner) {
			inventoryJSON(t, f.q.FleetProfile.Workspace, "fleet/"+f.owner+"/checkpoint-captures/"+f.suspend.CheckpointID+"/"+checkpoint.MemoryFileName, map[string]int{"version": 1})
		}, RecoveryRefusalSuspendAbortBinding, nil},
		// A jail output the receipt says it removed is an unconsumed file.
		"jail output remains": {func(t *testing.T, f inventorySettledOwner) {
			path := filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.owner, "persistent-disks", f.owner, "jails/firecracker", f.owner, "root", "checkpoint-"+f.suspend.CheckpointID+"-memory.bin")
			if e := os.WriteFile(path, []byte("ram"), 0600); e != nil {
				t.Fatal(e)
			}
		}, "", nil},
		// A second, unsettled suspend that reuses the settled checkpoint.
		"settled checkpoint reused": {func(t *testing.T, f inventorySettledOwner) {
			s := f.suspend
			s.Source.SuspendOperationID = strings.Repeat("6", 32)
			inventoryJSON(t, f.q.FleetProfile.Workspace, "fleet/"+f.owner+"/persistent-checkpoints/"+s.Source.SuspendOperationID+suspendIntentSuffix, s)
		}, RecoveryRefusalSuspendAbortBinding, nil},
		"suspend of another node": {func(t *testing.T, f inventorySettledOwner) {
			s := f.suspend
			s.Source.NodeID = "other"
			inventoryJSON(t, f.q.FleetProfile.Workspace, f.journal(suspendIntentSuffix), s)
		}, "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInventorySettledOwner(t)
			c.mutate(t, f)
			_, e := InspectRecoveryInventory(context.Background(), f.q)
			var refusal *RecoveryInventoryRefusal
			if e == nil || !errors.As(e, &refusal) {
				t.Fatalf("accepted or untyped: %v", e)
			}
			if c.reason != "" && refusal.Reason != c.reason {
				t.Fatalf("reason %q (%s), want %q", refusal.Reason, refusal.Path, c.reason)
			}
			if c.path != nil && refusal.Path != c.path(f) {
				t.Fatalf("path %q, want %q", refusal.Path, c.path(f))
			}
		})
	}
}

// TestRebootInventoryAcceptsSettledAbortBesidePublishedCheckpoint: the
// settled abort of a source whose next suspend succeeded, published and
// claimed (a real store publication: provenance, ownership, the five
// objects) and whose resumed runtime runs. The published lineage keeps its
// own closure; the aborted checkpoint ID must have no store entry.
func TestRebootInventoryAcceptsSettledAbortBesidePublishedCheckpoint(t *testing.T) {
	for _, name := range []string{"valid", "aborted checkpoint is the published one", "aborted operation is the completed suspend"} {
		t.Run(name, func(t *testing.T) {
			q, suspended, _, _ := inventoryWarmFixture(t)
			owner := q.Owners[0].OwnerOperationID
			s := suspended.Command
			s.Source.SuspendOperationID = strings.Repeat("6", 32)
			s.CheckpointID = strings.Repeat("3", 32)
			s.IssuedAt = suspended.Command.IssuedAt.Add(-time.Second)
			switch name {
			case "aborted checkpoint is the published one":
				s.CheckpointID = suspended.Manifest.CheckpointID
			case "aborted operation is the completed suspend":
				s.Source.SuspendOperationID = suspended.Command.Source.SuspendOperationID
			}
			c, r := settledAbortRecords(t, s, suspended.SourceExit.Runtime)
			root := q.FleetProfile.Workspace
			base := "fleet/" + owner + "/persistent-checkpoints/" + s.Source.SuspendOperationID
			if name != "aborted operation is the completed suspend" {
				inventoryJSON(t, root, base+suspendIntentSuffix, s)
			}
			inventoryJSON(t, root, base+suspendAbortIntentSuffix, c)
			inventoryJSON(t, root, base+suspendAbortReceiptSuffix, r)
			g, e := InspectRecoveryInventory(context.Background(), q)
			if name == "valid" {
				if e != nil || !g.Valid() {
					t.Fatal("settled abort beside a published checkpoint", e)
				}
				if _, ok := inventoryNode(g, base+suspendAbortReceiptSuffix); !ok {
					t.Fatal("receipt not in the graph")
				}
				if _, ok := inventoryNode(g, "fleet/"+owner+"/checkpoint-artifacts/"+suspended.Manifest.CheckpointID+".provenance.json"); !ok {
					t.Fatal("published provenance not in the graph")
				}
				return
			}
			var refusal *RecoveryInventoryRefusal
			if !errors.As(e, &refusal) || refusal.Reason != RecoveryRefusalSuspendAbortBinding {
				t.Fatalf("got %v", e)
			}
		})
	}
}

// TestRebootInventoryDeletedSettledOwner: a settled abort lifts the
// lifecycle fence (S3), so the production StopAuthorized and Delete run on
// the owner as on an ordinary one. The stopped owner and the deleted owner
// are both members: the delete closure admits the settled journal and the
// empty capture and store roots beside it, and nothing else.
func TestRebootInventoryDeletedSettledOwner(t *testing.T) {
	for _, name := range []string{"valid", "receipt removed after the delete", "unsettled suspend beside the journal", "store entry"} {
		t.Run(name, func(t *testing.T) {
			var settled inventorySettledOwner
			q, owner, head := deletedOwnerFixtureRunning(t, false, false, func(q RecoveryInventoryRequest, owner, head string) {
				var prepared PersistentOwnership
				raw, e := os.ReadFile(filepath.Join(q.FleetProfile.Workspace, "fleet", owner, "persistent-ownership", owner+".prepared.json"))
				if e != nil || decode(raw, &prepared) != nil {
					t.Fatal("prepared fixture", e)
				}
				s := inventorySettledSuspend(q, owner, strings.Repeat("8", 32), strings.Repeat("4", 32), prepared)
				c, r := settledAbortRecords(t, s, inventorySourceRuntime(q, prepared))
				settled = inventorySettledOwner{q: q, owner: owner, suspend: s, abort: c, receipt: r}
				root := q.FleetProfile.Workspace
				inventoryJSON(t, root, settled.journal(suspendIntentSuffix), s)
				inventoryJSON(t, root, settled.journal(suspendAbortIntentSuffix), c)
				inventoryJSON(t, root, settled.journal(suspendAbortReceiptSuffix), r)
				for _, family := range []string{"checkpoint-captures", "checkpoint-artifacts"} {
					if e := os.Mkdir(filepath.Join(root, "fleet", owner, family), 0700); e != nil {
						t.Fatal(e)
					}
				}
			})
			if receipt, e := deleteInFixture(t, q, owner, head); e != nil || !receipt.Valid() {
				t.Fatal("delete of a settled owner", e)
			}
			root := q.FleetProfile.Workspace
			switch name {
			case "receipt removed after the delete":
				if e := os.Remove(filepath.Join(root, settled.journal(suspendAbortReceiptSuffix))); e != nil {
					t.Fatal(e)
				}
			case "unsettled suspend beside the journal":
				// It parses as this owner's suspend intent; the delete
				// closure admits whole settled triples only.
				other := settled.suspend
				other.Source.SuspendOperationID = strings.Repeat("6", 32)
				other.CheckpointID = strings.Repeat("3", 32)
				inventoryJSON(t, root, "fleet/"+owner+"/persistent-checkpoints/"+other.Source.SuspendOperationID+suspendIntentSuffix, other)
			case "store entry":
				inventoryJSON(t, root, "fleet/"+owner+"/checkpoint-artifacts/"+settled.suspend.CheckpointID+".ownership.json", map[string]int{"version": 1})
			}
			g, e := InspectRecoveryInventory(context.Background(), q)
			if name == "valid" {
				if e != nil || !g.Valid() {
					t.Fatal("deleted settled owner refused", e)
				}
				if _, ok := inventoryNode(g, settled.journal(suspendAbortReceiptSuffix)); !ok {
					t.Fatal("receipt not in the graph")
				}
				return
			}
			var refusal *RecoveryInventoryRefusal
			if !errors.As(e, &refusal) || refusal.Reason != RecoveryRefusalDeletedOwnerHistory {
				t.Fatalf("got %v", e)
			}
		})
	}
}
