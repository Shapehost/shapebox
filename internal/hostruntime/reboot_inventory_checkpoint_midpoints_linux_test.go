//go:build linux

package hostruntime

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// The checkpoint package owns a separate fault hook. To represent the
// interval between its two calls, stop the manager after its durable intent
// and run only the production retirement under the owner's lock.
func retireDeletedPin(t *testing.T, f checkpointDeletedInventory) {
	t.Helper()
	lock, err := persistentLock(f.base())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	store, err := openOwnedCheckpointStore(lock, f.base())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	pin := f.command.Checkpoints[0]
	evidence := checkpointCleanupIntegrity(f.command, pin)
	if evidence == nil {
		t.Fatal("missing D1 evidence")
	}
	owner, err := store.RetireDamaged(t.Context(), pin.CheckpointID, pin.ManifestSHA256, *evidence)
	if err != nil || owner.Phase != "retired" {
		t.Fatal("retirement", err)
	}
}

func checkDeletePinProgress(t *testing.T, f checkpointDeletedInventory, collected int) {
	t.Helper()
	reader, err := checkpoint.OpenReader(filepath.Join(f.base(), "checkpoint-artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	for i, pin := range f.command.Checkpoints {
		r, done, err := reader.ReadCollectionMetadata(t.Context(), pin.CheckpointID, pin.ManifestSHA256)
		if err != nil || done != (i < collected) {
			t.Fatalf("pin %d collected %v, want %d collected: %v", i, done, collected, err)
		}
		if done && (!r.Valid() || !checkpointCollectionIntegrityMatches(f.command, pin, r)) {
			t.Fatal("wrong collection receipt for pin", i)
		}
	}
}

func TestRebootInventoryCheckpointDeletionMidpoints(t *testing.T) {
	steps := []string{
		"intent", "retired", "collected", "capture-directory", "runtime",
		"first-pin", "second-pin", "backing-memory", "backing-state", "resumed-runtime",
	}
	for _, name := range []string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName} {
		steps = append(steps, "capture-"+name)
	}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			var f checkpointDeletedInventory
			var fleet *PersistentFleet
			switch step {
			case "first-pin", "second-pin", "backing-memory", "backing-state", "resumed-runtime":
				multi, fl := prepareCheckpointDeletedMultiCycle(t, false)
				f, fleet = multi.checkpointDeletedInventory, fl
			default:
				f, fleet = prepareCheckpointDeleteInventory(t, checkpoint.MemoryFileName)
			}
			var kind, label string
			after := true
			collected := len(f.command.Checkpoints)
			switch step {
			case "intent", "retired":
				kind, label = "dirfsync", "dir:"+checkpointCleanupFamily
				collected = 0
			case "collected", "first-pin", "second-pin":
				// Entering the capture cleanup plan requires the pin's store
				// collection to have completed. A later pin must still be held.
				if step == "first-pin" {
					collected = 1
				}
				id := f.command.Checkpoints[collected-1].CheckpointID
				kind, label, after = "create", "exclusive:"+snapshotHash("checkpoint-captures/"+id)+".json", false
			case "capture-directory":
				kind, label = "rmdir", "payload:"+f.id()
			case "backing-memory":
				kind, label = "unlink", "payload:checkpoint-memory.bin"
			case "backing-state":
				kind, label = "unlink", "payload:checkpoint-state.bin"
			case "runtime", "resumed-runtime":
				kind, label = "rmdir", "persistent-delete:"+f.command.StartOperationID
			default:
				kind, label = "unlink", "payload:"+strings.TrimPrefix(step, "capture-")
			}
			cut := errors.New("stop checkpoint delete")
			setDurableHook(t, func(op durableOp) error {
				if op.Kind == kind && op.Label == label && op.Done == after && op.Err == nil {
					return cut
				}
				return nil
			})
			_, err := attemptCheckpointDelete(t, fleet, f.command)
			durableHook = nil
			if !errors.Is(err, cut) {
				t.Fatal("missed interruption", kind, label, err)
			}
			if step == "retired" {
				retireDeletedPin(t, f)
			}
			if _, err := os.Lstat(filepath.Join(f.base(), checkpointCleanupFamily, "completed.json")); !os.IsNotExist(err) {
				t.Fatal("unexpected completion", err)
			}
			checkDeletePinProgress(t, f, collected)
			root := f.q.Root.AllowedParent.Path
			before := inventoryTree(t, root)
			requireAbortInventoryRefusal(t, f.q, RecoveryRefusalUnfinishedCheckpointDeletion)
			if !maps.Equal(before, inventoryTree(t, root)) {
				t.Fatal("inspection mutated unfinished delete")
			}
			f.result = runCheckpointDelete(t, fleet, f.command)
			g, err := InspectRecoveryInventory(t.Context(), f.q)
			if err != nil || !RebootCheckpointDeletedOwnerBound(g, f.binding()) {
				t.Fatal("missing deletion binding after replay", err)
			}
			if again := runCheckpointDelete(t, fleet, f.command); snapshotHash(again) != snapshotHash(f.result) {
				t.Fatal("completion replay changed receipt")
			}
		})
	}
}
