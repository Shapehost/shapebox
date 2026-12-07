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
)

// disposedRecords returns the disposal command and receipt an S5b disposal of
// suspend s writes after an owner_lost observation: two jail outputs were
// left at rest and removed.
func disposedRecords(t *testing.T, s SuspendCommand) (SuspendResidueDisposalCommand, SuspendResidueDisposalResult) {
	t.Helper()
	now := time.Now().UTC()
	if !now.After(s.IssuedAt) {
		now = s.IssuedAt.Add(time.Second)
	}
	q := SuspendRecoveryProbe{Version: 1, ChallengeID: strings.Repeat("7", 32), Suspend: s, IssuedAt: now, ExpiresAt: now.Add(SuspendRecoveryProbeWindow)}
	residue := []SuspendResidueObject{{Name: "jail/checkpoint-" + s.CheckpointID + "-memory.bin", Device: 1, Inode: 10, Bytes: 1 << 20}, {Name: "jail/checkpoint-" + s.CheckpointID + "-state.bin", Device: 1, Inode: 11, Bytes: 14749}}
	o := SuspendRecoveryObservation{Version: 1, Probe: q, RequestSHA256: q.SHA256(), Class: SuspendResidueOwnerLost, Residue: residue, ObservedAt: now}
	c := SuspendResidueDisposalCommand{Version: 1, OperationID: disposalOperationID, Observation: o, IssuedAt: now}
	r := SuspendResidueDisposalResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Removed: residue, CompletedAt: now}
	if !s.Valid() || !c.Valid() || !r.ValidFor(c) {
		t.Fatal("disposed fixture")
	}
	return c, r
}

// inventoryDisposedOwner is an owner whose suspend failed after its intent
// and whose R4 residue the platform operator disposed of (S5b): the journal
// holds the intent, the disposal intent and the failed receipt (and, with
// abort set, the abort intent a helper crash left), and the capture staging
// and store roots are empty.
type inventoryDisposedOwner struct {
	q        RecoveryInventoryRequest
	owner    string
	suspend  SuspendCommand
	disposal SuspendResidueDisposalCommand
	receipt  SuspendResidueDisposalResult
}

func (f inventoryDisposedOwner) journal(suffix string) string {
	return "fleet/" + f.owner + "/persistent-checkpoints/" + f.suspend.Source.SuspendOperationID + suffix
}

// writeDisposed writes the settled failure of a suspend of start.
func writeDisposed(t *testing.T, q RecoveryInventoryRequest, owner string, prepared PersistentOwnership, abort bool) inventoryDisposedOwner {
	t.Helper()
	s := inventorySettledSuspend(q, owner, strings.Repeat("8", 32), strings.Repeat("4", 32), prepared)
	c, r := disposedRecords(t, s)
	f := inventoryDisposedOwner{q: q, owner: owner, suspend: s, disposal: c, receipt: r}
	root := q.FleetProfile.Workspace
	inventoryJSON(t, root, f.journal(suspendIntentSuffix), s)
	inventoryJSON(t, root, f.journal(suspendDisposeIntentSuffix), c)
	inventoryJSON(t, root, f.journal(suspendFailedSuffix), r)
	if abort {
		a, _ := settledAbortRecords(t, s, inventorySourceRuntime(q, prepared))
		inventoryJSON(t, root, f.journal(suspendAbortIntentSuffix), a)
	}
	for _, name := range []string{"checkpoint-captures", "checkpoint-artifacts"} {
		if e := os.MkdirAll(filepath.Join(root, "fleet", owner, name), 0700); e != nil {
			t.Fatal(e)
		}
	}
	return f
}

func newInventoryDisposedOwner(t *testing.T, abort bool) inventoryDisposedOwner {
	t.Helper()
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	prepared := add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	return writeDisposed(t, q, owner, prepared, abort)
}

// TestRebootInventoryAcceptsSettledSuspendFailure (CKP-105 S5b): the settled
// failure is a typed member bound to the source's route, with or without the
// abort intent a helper crash left; the owner is the owner that was running
// at the reboot as far as its route and launch records go.
func TestRebootInventoryAcceptsSettledSuspendFailure(t *testing.T) {
	for _, abort := range []bool{false, true} {
		f := newInventoryDisposedOwner(t, abort)
		g, e := InspectRecoveryInventory(context.Background(), f.q)
		if e != nil || !g.Valid() {
			t.Fatal("settled failure refused", abort, e)
		}
		requireInventoryEdge(t, g, f.journal(suspendIntentSuffix), "fleet/"+f.owner+".json")
		requireInventoryEdge(t, g, f.journal(suspendDisposeIntentSuffix), f.journal(suspendIntentSuffix))
		requireInventoryEdge(t, g, f.journal(suspendFailedSuffix), f.journal(suspendDisposeIntentSuffix))
		if abort {
			requireInventoryEdge(t, g, f.journal(suspendAbortIntentSuffix), f.journal(suspendIntentSuffix))
		}
	}
}

// TestRebootInventoryRefusesUnsettledSuspendFailure: every other shape
// refuses with its typed reason; an unfinished disposal names the intent.
func TestRebootInventoryRefusesUnsettledSuspendFailure(t *testing.T) {
	type tc struct {
		mutate func(*testing.T, inventoryDisposedOwner)
		reason string
		path   func(inventoryDisposedOwner) string
	}
	remove := func(suffix string) func(*testing.T, inventoryDisposedOwner) {
		return func(t *testing.T, f inventoryDisposedOwner) {
			if e := os.Remove(filepath.Join(f.q.FleetProfile.Workspace, f.journal(suffix))); e != nil {
				t.Fatal(e)
			}
		}
	}
	intentPath := func(f inventoryDisposedOwner) string { return f.journal(suspendIntentSuffix) }
	for name, c := range map[string]tc{
		"disposal without receipt": {remove(suspendFailedSuffix), RecoveryRefusalSuspendUnsettled, intentPath},
		"receipt without disposal": {remove(suspendDisposeIntentSuffix), RecoveryRefusalSuspendDisposalBinding, func(f inventoryDisposedOwner) string { return f.journal(suspendFailedSuffix) }},
		"disposal without intent":  {remove(suspendIntentSuffix), RecoveryRefusalSuspendDisposalBinding, func(f inventoryDisposedOwner) string { return f.journal(suspendDisposeIntentSuffix) }},
		"tampered receipt": {func(t *testing.T, f inventoryDisposedOwner) {
			r := f.receipt
			r.Removed = r.Removed[:1]
			inventoryJSON(t, f.q.FleetProfile.Workspace, f.journal(suspendFailedSuffix), r)
		}, RecoveryRefusalSuspendDisposalRecord, nil},
		"disposal of another checkpoint": {func(t *testing.T, f inventoryDisposedOwner) {
			s := f.suspend
			s.CheckpointID = strings.Repeat("2", 32)
			c, r := disposedRecords(t, s)
			inventoryJSON(t, f.q.FleetProfile.Workspace, f.journal(suspendDisposeIntentSuffix), c)
			inventoryJSON(t, f.q.FleetProfile.Workspace, f.journal(suspendFailedSuffix), r)
		}, RecoveryRefusalSuspendDisposalBinding, nil},
		"abort receipt beside the failure": {func(t *testing.T, f inventoryDisposedOwner) {
			a, r := settledAbortRecords(t, f.suspend, inventorySourceRuntime(f.q, PersistentOwnership{OperationID: f.suspend.Source.StartOperationID, CommandSHA256: f.suspend.Source.StartCommandSHA256}))
			inventoryJSON(t, f.q.FleetProfile.Workspace, f.journal(suspendAbortIntentSuffix), a)
			inventoryJSON(t, f.q.FleetProfile.Workspace, f.journal(suspendAbortReceiptSuffix), r)
		}, "", nil},
		"store entry for the checkpoint": {func(t *testing.T, f inventoryDisposedOwner) {
			inventoryJSON(t, f.q.FleetProfile.Workspace, "fleet/"+f.owner+"/checkpoint-artifacts/"+f.suspend.CheckpointID+".provenance.json", map[string]int{"version": 1})
		}, RecoveryRefusalSuspendDisposalBinding, nil},
		"capture staging remains": {func(t *testing.T, f inventoryDisposedOwner) {
			if e := os.Mkdir(filepath.Join(f.q.FleetProfile.Workspace, "fleet", f.owner, "checkpoint-captures", f.suspend.CheckpointID), 0700); e != nil {
				t.Fatal(e)
			}
		}, RecoveryRefusalSuspendDisposalBinding, nil},
		"suspend of another owner's route": {func(t *testing.T, f inventoryDisposedOwner) {
			s := f.suspend
			s.Source.StartCommandSHA256 = strings.Repeat("0", 64)
			c, r := disposedRecords(t, s)
			root := f.q.FleetProfile.Workspace
			inventoryJSON(t, root, f.journal(suspendIntentSuffix), s)
			inventoryJSON(t, root, f.journal(suspendDisposeIntentSuffix), c)
			inventoryJSON(t, root, f.journal(suspendFailedSuffix), r)
		}, "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInventoryDisposedOwner(t, false)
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

// disposedDrainFixture is an installed root whose owner was stopped by the
// production StopAuthorized and then carries a settled failure journal; when
// deleted is set, the production Delete ran on it through the retirement
// fence (the operator's dead-owner retirement precedes the delete in
// production: the R4 owner has no live runtime to stop).
func disposedDrainFixture(t *testing.T, deleted, abort bool) (RecoveryInventoryRequest, string, inventoryDisposedOwner) {
	t.Helper()
	q, owner, head := deletedOwnerFixtureRunning(t, false, false, nil)
	var prepared PersistentOwnership
	raw, e := os.ReadFile(filepath.Join(q.FleetProfile.Workspace, "fleet", owner, "persistent-ownership", owner+".prepared.json"))
	if e != nil || decode(raw, &prepared) != nil {
		t.Fatal("prepared fixture", e)
	}
	f := writeDisposed(t, q, owner, prepared, abort)
	if deleted {
		if receipt, e := deleteInFixture(t, q, owner, head); e != nil || !receipt.Valid() {
			t.Fatal("delete of a disposed owner", e)
		}
	}
	return q, filepath.Join(q.FleetProfile.Workspace, "fleet", owner), f
}

// TestSettledSuspendFailureDrainAndDelete (CKP-105 S5b): an owner whose only
// checkpoint history is a settled failure is terminal drain evidence, stopped
// or deleted; the delete runs through the retirement fence and the deleted
// owner is an inventory member; the shutdown verifier dispatches to the
// settled verifier.
func TestSettledSuspendFailureDrainAndDelete(t *testing.T) {
	requireRootOwnedNamespace(t)
	for _, c := range []struct {
		name           string
		deleted, abort bool
	}{{"stopped", false, false}, {"deleted", true, false}, {"deleted after an abort crash", true, true}} {
		t.Run(c.name, func(t *testing.T) {
			q, workspace, _ := disposedDrainFixture(t, c.deleted, c.abort)
			ctx := context.Background()
			if err := VerifySettledSuspendHistory(ctx, workspace); err != nil {
				t.Fatal("settled history", err)
			}
			if err := VerifyCompletedShutdownHistory(ctx, workspace); err != nil {
				t.Fatal("shutdown history", err)
			}
			if _, err := InspectRecoveryInventory(ctx, q); err != nil {
				t.Fatal("inventory", err)
			}
		})
	}
}

// TestSettledSuspendFailureDrainRefusesOtherShapes: an unfinished disposal,
// a receipt without its intent, an abort receipt beside the failure, a store
// entry or a remaining capture refuses.
func TestSettledSuspendFailureDrainRefusesOtherShapes(t *testing.T) {
	requireRootOwnedNamespace(t)
	for name, mutate := range map[string]func(*testing.T, string, inventoryDisposedOwner){
		"disposal without receipt": func(t *testing.T, ws string, f inventoryDisposedOwner) {
			if err := os.Remove(filepath.Join(ws, "persistent-checkpoints", f.suspend.Source.SuspendOperationID+suspendFailedSuffix)); err != nil {
				t.Fatal(err)
			}
		},
		"receipt without disposal": func(t *testing.T, ws string, f inventoryDisposedOwner) {
			if err := os.Remove(filepath.Join(ws, "persistent-checkpoints", f.suspend.Source.SuspendOperationID+suspendDisposeIntentSuffix)); err != nil {
				t.Fatal(err)
			}
		},
		"store entry": func(t *testing.T, ws string, f inventoryDisposedOwner) {
			inventoryJSON(t, ws, "checkpoint-artifacts/"+f.suspend.CheckpointID+".provenance.json", map[string]int{"version": 1})
		},
		"capture staging": func(t *testing.T, ws string, f inventoryDisposedOwner) {
			if err := os.Mkdir(filepath.Join(ws, "checkpoint-captures", f.suspend.CheckpointID), 0700); err != nil {
				t.Fatal(err)
			}
		},
		"jail output": func(t *testing.T, ws string, f inventoryDisposedOwner) {
			path := filepath.Join(ws, "persistent-disks", f.owner, "jails", "firecracker", f.owner, "root", "checkpoint-"+f.suspend.CheckpointID+"-memory.bin")
			if err := os.WriteFile(path, []byte("ram"), 0600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, ws, f := disposedDrainFixture(t, false, false)
			ctx := context.Background()
			if err := VerifySettledSuspendHistory(ctx, ws); err != nil {
				t.Fatal("baseline", err)
			}
			mutate(t, ws, f)
			if err := VerifySettledSuspendHistory(ctx, ws); err == nil {
				t.Fatal("accepted", name)
			}
		})
	}
}
