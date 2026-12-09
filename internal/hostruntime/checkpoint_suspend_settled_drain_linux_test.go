//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// settledDrainFixture is an installed root (<root>/fleet/<owner>, the fleet
// routes beside it) whose owner had a suspend fail after its intent and
// aborted back to running, then was stopped by the production StopAuthorized
// (a graceful shutdown, persistent-shutdown records) and, when deleted is
// set, deleted by the production Delete. With settled false it is the same
// owner without the abort: the control.
func settledDrainFixture(t *testing.T, settled, deleted bool) (RecoveryInventoryRequest, string, inventorySettledOwner) {
	t.Helper()
	var f inventorySettledOwner
	q, owner, head := deletedOwnerFixtureRunning(t, false, false, func(q RecoveryInventoryRequest, owner, head string) {
		if !settled {
			return
		}
		var prepared PersistentOwnership
		raw, e := os.ReadFile(filepath.Join(q.FleetProfile.Workspace, "fleet", owner, "persistent-ownership", owner+".prepared.json"))
		if e != nil || decode(raw, &prepared) != nil {
			t.Fatal("prepared fixture", e)
		}
		s := inventorySettledSuspend(q, owner, strings.Repeat("8", 32), strings.Repeat("4", 32), prepared)
		c, r := settledAbortRecords(t, s, inventorySourceRuntime(q, prepared))
		f = inventorySettledOwner{q: q, owner: owner, suspend: s, abort: c, receipt: r}
		root := q.FleetProfile.Workspace
		inventoryJSON(t, root, f.journal(suspendIntentSuffix), s)
		inventoryJSON(t, root, f.journal(suspendAbortIntentSuffix), c)
		inventoryJSON(t, root, f.journal(suspendAbortReceiptSuffix), r)
		for _, family := range []string{"checkpoint-captures", "checkpoint-artifacts"} {
			if e := os.Mkdir(filepath.Join(root, "fleet", owner, family), 0700); e != nil {
				t.Fatal(e)
			}
		}
	})
	if deleted {
		if receipt, e := deleteInFixture(t, q, owner, head); e != nil || !receipt.Valid() {
			t.Fatal("delete", e)
		}
	}
	return q, filepath.Join(q.FleetProfile.Workspace, "fleet", owner), f
}

// TestSettledSuspendOwnerDrain (CKP-105 S5a): an owner whose only checkpoint
// history is settled suspend aborts is terminal drain evidence exactly like
// an owner without checkpoint history, stopped or deleted; its graceful
// shutdown verifies as an ordinary one. With AGENTS_CLOUD_DRAIN_TEST_BINARY
// (a `go test -c` binary of internal/serviceinstall) the installed consumer,
// the drain walk under m3teardown, m5teardown, nodeteardown and shapebox node
// network-recover, runs over the root (TestSettledSuspendDrainFixture).
func TestSettledSuspendOwnerDrain(t *testing.T) {
	requireRootOwnedNamespace(t)
	for _, c := range []struct {
		name             string
		settled, deleted bool
	}{{"control stopped", false, false}, {"settled stopped", true, false}, {"settled deleted", true, true}} {
		t.Run(c.name, func(t *testing.T) {
			q, workspace, f := settledDrainFixture(t, c.settled, c.deleted)
			ctx := context.Background()
			err := VerifySettledSuspendHistory(ctx, workspace)
			if (err == nil) != c.settled {
				t.Fatal("settled history", err)
			}
			if err = VerifyCompletedShutdownHistory(ctx, workspace); err != nil {
				t.Fatal("graceful shutdown of the owner", err)
			}
			if _, err = InspectRecoveryInventory(ctx, q); err != nil {
				t.Fatal("inventory", err)
			}
			binary := os.Getenv("AGENTS_CLOUD_DRAIN_TEST_BINARY")
			if binary == "" {
				t.Log("AGENTS_CLOUD_DRAIN_TEST_BINARY unset: the service drain walk not run")
				return
			}
			if !filepath.IsAbs(binary) {
				t.Fatal("absolute drain test binary required")
			}
			checkpointID := "-"
			if c.settled {
				checkpointID = f.suspend.CheckpointID
			}
			command := exec.Command(binary, "-test.run", "^TestSettledSuspendDrainFixture$", "-test.v", "-test.count=1")
			command.Env = append(os.Environ(), "AGENTS_CLOUD_SETTLED_DRAIN_ROOT="+q.FleetProfile.Workspace, "AGENTS_CLOUD_SETTLED_DRAIN_OWNER="+filepath.Base(workspace), "AGENTS_CLOUD_SETTLED_DRAIN_CHECKPOINT="+checkpointID)
			output, err := command.CombinedOutput()
			t.Logf("serviceinstall settled drain fixture: %s", output)
			if err != nil || !strings.Contains(string(output), "--- PASS: TestSettledSuspendDrainFixture") {
				t.Fatal("serviceinstall settled drain fixture", err)
			}
		})
	}
}

// TestSettledSuspendHistoryRefusesOtherShapes: anything beside or instead of
// the settled closure refuses, and so does the shutdown verifier that
// dispatches to it.
func TestSettledSuspendHistoryRefusesOtherShapes(t *testing.T) {
	requireRootOwnedNamespace(t)
	write := func(t *testing.T, path string, v any) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, mutate := range map[string]func(*testing.T, string, inventorySettledOwner){
		"receipt missing": func(t *testing.T, ws string, f inventorySettledOwner) {
			if err := os.Remove(filepath.Join(ws, "persistent-checkpoints", f.suspend.Source.SuspendOperationID+suspendAbortReceiptSuffix)); err != nil {
				t.Fatal(err)
			}
		},
		"abort intent missing": func(t *testing.T, ws string, f inventorySettledOwner) {
			if err := os.Remove(filepath.Join(ws, "persistent-checkpoints", f.suspend.Source.SuspendOperationID+suspendAbortIntentSuffix)); err != nil {
				t.Fatal(err)
			}
		},
		"unknown record": func(t *testing.T, ws string, f inventorySettledOwner) {
			write(t, filepath.Join(ws, "persistent-checkpoints", strings.Repeat("9", 32)+".unknown.json"), map[string]int{"version": 1})
		},
		"second unsettled suspend": func(t *testing.T, ws string, f inventorySettledOwner) {
			s := f.suspend
			s.Source.SuspendOperationID = strings.Repeat("6", 32)
			s.CheckpointID = strings.Repeat("3", 32)
			write(t, filepath.Join(ws, "persistent-checkpoints", s.Source.SuspendOperationID+suspendIntentSuffix), s)
		},
		"another owner's abort": func(t *testing.T, ws string, f inventorySettledOwner) {
			s := f.suspend
			s.Source.SuspendOperationID = strings.Repeat("6", 32)
			s.CheckpointID = strings.Repeat("3", 32)
			s.Source.DiskOwnerOperationID = strings.Repeat("1", 32)
			c, r := settledAbortRecords(t, s, f.receipt.Runtime)
			dir := filepath.Join(ws, "persistent-checkpoints", s.Source.SuspendOperationID)
			write(t, dir+suspendIntentSuffix, s)
			write(t, dir+suspendAbortIntentSuffix, c)
			write(t, dir+suspendAbortReceiptSuffix, r)
		},
		"store entry": func(t *testing.T, ws string, f inventorySettledOwner) {
			write(t, filepath.Join(ws, "checkpoint-artifacts", f.suspend.CheckpointID+".provenance.json"), map[string]int{"version": 1})
		},
		"capture staging": func(t *testing.T, ws string, f inventorySettledOwner) {
			if err := os.Mkdir(filepath.Join(ws, "checkpoint-captures", f.suspend.CheckpointID), 0700); err != nil {
				t.Fatal(err)
			}
		},
		"jail output": func(t *testing.T, ws string, f inventorySettledOwner) {
			path := filepath.Join(ws, "persistent-disks", f.owner, "jails", "firecracker", f.owner, "root", "checkpoint-"+f.suspend.CheckpointID+"-state.bin")
			if err := os.WriteFile(path, []byte("state"), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"collection family": func(t *testing.T, ws string, f inventorySettledOwner) {
			if err := os.Mkdir(filepath.Join(ws, "checkpoint-collections"), 0700); err != nil {
				t.Fatal(err)
			}
		},
		"journal symlink": func(t *testing.T, ws string, f inventorySettledOwner) {
			path := filepath.Join(ws, "persistent-checkpoints", f.suspend.Source.SuspendOperationID+suspendAbortReceiptSuffix)
			if err := os.Rename(path, path+".moved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".moved", path); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, ws, f := settledDrainFixture(t, true, false)
			ctx := context.Background()
			if err := VerifySettledSuspendHistory(ctx, ws); err != nil {
				t.Fatal("baseline", err)
			}
			mutate(t, ws, f)
			if err := VerifySettledSuspendHistory(ctx, ws); err == nil {
				t.Fatal("accepted", name)
			}
			if err := VerifyCompletedShutdownHistory(ctx, ws); err == nil {
				t.Fatal("shutdown verifier accepted", name)
			}
		})
	}
}

// TestSettledSuspendBesideCollectedHistory: a settled abort beside a lineage
// that later suspended, resumed and was cleaned is judged by the collected
// verifier, whose projection reads the settled records; the settled-only
// verifier refuses it (it published).
func TestSettledSuspendBesideCollectedHistory(t *testing.T) {
	p, s := checkpointDrainFixture(t)
	ctx := context.Background()
	before, err := VerifyCollectedCheckpointHistory(ctx, p.Workspace)
	if err != nil {
		t.Fatal("baseline", err)
	}
	abort := s.Command
	abort.Source.SuspendOperationID = strings.Repeat("6", 32)
	abort.CheckpointID = strings.Repeat("3", 32)
	c, r := settledAbortRecords(t, abort, s.SourceExit.Runtime)
	dir := filepath.Join(p.Workspace, "persistent-checkpoints")
	for name, v := range map[string]any{abort.Source.SuspendOperationID + suspendIntentSuffix: abort, abort.Source.SuspendOperationID + suspendAbortIntentSuffix: c, abort.Source.SuspendOperationID + suspendAbortReceiptSuffix: r} {
		if err = writeExclusive(dir, name, v); err != nil {
			t.Fatal(err)
		}
	}
	after, err := VerifyCollectedCheckpointHistory(ctx, p.Workspace)
	if err != nil {
		t.Fatal("collected history beside a settled abort", err)
	}
	if len(after.Operations) != len(before.Operations) || after.DiskOwnerOperationID != before.DiskOwnerOperationID {
		t.Fatalf("operations %v, before %v", after.Operations, before.Operations)
	}
	if err = VerifySettledSuspendHistory(ctx, p.Workspace); err == nil {
		t.Fatal("settled-only verifier accepted a published lineage")
	}
	// Without its receipt the abort is unsettled: the cleanup's projection
	// holds an active suspend and refuses.
	if err = os.Remove(filepath.Join(dir, abort.Source.SuspendOperationID+suspendAbortReceiptSuffix)); err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyCollectedCheckpointHistory(ctx, p.Workspace); err == nil {
		t.Fatal("collected verifier accepted an unsettled abort")
	}
}

// TestPublishedTransitionDrainBesideSettledAbort (the #940 lesson: drain
// verifiers are tested on published stores): the published K.1 -> K.2 ->
// K.3 lineage of TestPublishedTransitionLifecycleDrain, written at the helper
// unit's gid, with a settled abort of its ordinary suspend's source beside
// it. The transition verifier, its shutdown dispatch and, with
// AGENTS_CLOUD_DRAIN_TEST_BINARY, the installed drain walk, the r4 plan's
// workspace drain and shapebox node network-recover accept it, and the typed
// pin's publication record is still checked (TestPublishedTransitionDrainFixture).
// The settled abort's checkpoint must have no store entry.
func TestPublishedTransitionDrainBesideSettledAbort(t *testing.T) {
	requireRootOwnedNamespace(t)
	for _, name := range []string{"settled", "aborted checkpoint published"} {
		t.Run(name, func(t *testing.T) {
			root, workspace, profile := publishedTransitionWorkspace(t, helperServiceGID)
			ctx := context.Background()
			typed, ordinary := transitionCleanedPins(t, workspace)
			dir := filepath.Join(workspace, "persistent-checkpoints")
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var template SuspendCommand
			for _, e := range entries {
				if !strings.HasSuffix(e.Name(), suspendIntentSuffix) {
					continue
				}
				var s SuspendCommand
				raw, err := readJournalFile(filepath.Join(dir, e.Name()), false)
				if err != nil || decode(raw, &s) != nil {
					t.Fatal("suspend intent", err)
				}
				if s.CheckpointID == ordinary && s.ColdOrigin == nil {
					template = s
				}
			}
			if template.Version == 0 {
				t.Fatal("no ordinary suspend intent")
			}
			abort := template
			abort.Source.SuspendOperationID = strings.Repeat("6", 32)
			abort.CheckpointID = strings.Repeat("3", 32)
			if name == "aborted checkpoint published" {
				// The published ordinary capture's ID: the projection
				// never lets a settled checkpoint be another suspend's.
				abort.CheckpointID = ordinary
			}
			runtime := checkpointRuntimeFixture(abort.Source.StartOperationID, abort.Source.StartCommandSHA256, abort.Compatibility.HostBootID)
			c, r := settledAbortRecords(t, abort, runtime)
			for n, v := range map[string]any{abort.Source.SuspendOperationID + suspendIntentSuffix: abort, abort.Source.SuspendOperationID + suspendAbortIntentSuffix: c, abort.Source.SuspendOperationID + suspendAbortReceiptSuffix: r} {
				if err = writeExclusive(dir, n, v); err != nil {
					t.Fatal(err)
				}
			}
			_, verr := VerifyTransitionCleanedCheckpointHistory(ctx, workspace)
			serr := VerifyCompletedShutdownHistory(ctx, workspace)
			if name != "settled" {
				if verr == nil {
					t.Fatal("transition verifier accepted a settled abort of a published checkpoint")
				}
				return
			}
			if verr != nil || serr != nil {
				t.Fatalf("published transition lineage beside a settled abort: verifier %v, shutdown %v", verr, serr)
			}
			if err = VerifySettledSuspendHistory(ctx, workspace); err == nil {
				t.Fatal("settled-only verifier accepted a published lineage")
			}
			binary := os.Getenv("AGENTS_CLOUD_DRAIN_TEST_BINARY")
			if binary == "" {
				t.Log("AGENTS_CLOUD_DRAIN_TEST_BINARY unset: the service drain walk not run")
				return
			}
			if !filepath.IsAbs(binary) {
				t.Fatal("absolute drain test binary required")
			}
			for _, gid := range []int{helperServiceGID, 0} {
				output, err := runAs(t, binary, "TestPublishedTransitionDrainFixture", gid, "AGENTS_CLOUD_PUBLISHED_DRAIN_ROOT="+root, "AGENTS_CLOUD_PUBLISHED_DRAIN_PROFILE="+profile, "AGENTS_CLOUD_PUBLISHED_DRAIN_OWNER="+publishedDrainOwner, "AGENTS_CLOUD_PUBLISHED_DRAIN_TYPED="+typed)
				t.Logf("serviceinstall published drain fixture at gid %d:\n%s", gid, output)
				if err != nil {
					t.Errorf("serviceinstall published drain fixture beside a settled abort at gid %d: %v", gid, err)
				}
			}
		})
	}
}
