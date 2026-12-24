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

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// Use the actual store and checkpoint cleanup writer. Only the guest exit and
// shutdown are simulated. No live process or host privilege outside the fixture.
func teardownWarmFixture(t *testing.T, mixed bool) (RecoveryInventoryRequest, func(string, string, uint32) PersistentOwnership, PersistentStatus) {
	t.Helper()
	var configure func(*RecoveryInventoryRequest)
	if mixed {
		configure = func(q *RecoveryInventoryRequest) { configureInventoryLane(t, q) }
	}
	return teardownWarmConfigured(t, mixed, configure)
}

func teardownWarmConfigured(t *testing.T, mixed bool, configure func(*RecoveryInventoryRequest)) (RecoveryInventoryRequest, func(string, string, uint32) PersistentOwnership, PersistentStatus) {
	t.Helper()
	q, suspended, resumed, _, add := inventoryCheckpointFixtureWithDiskSize(t, configure, true, true, teardownDiskBytes)
	root := q.FleetProfile.Workspace
	owner := q.Owners[0].OwnerOperationID
	base := filepath.Join(root, "fleet", owner)
	id := resumed.Runtime.OperationID
	stopID := strings.Repeat("8", 32)
	st := stopTeardownWarm(t, base, suspended, resumed, stopID, resumed.CompletedAt.Add(time.Second))
	if mixed {
		addDeletedTeardownFork(t, &q, add, st)
	}
	fleet := &PersistentFleet{ctx: context.Background(), p: q.FleetProfile, dir: filepath.Join(root, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{}}
	src := suspended.Command.Source
	c := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("7", 32), MachineID: src.MachineID, NodeID: q.NodeID, NodeGenerationSHA256: q.OldGeneration.hash(), StartOperationID: id, StartCommandSHA256: st.CommandSHA256, DiskOwnerOperationID: owner, ProfileSHA256: src.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: suspended.Manifest.CheckpointID, ManifestSHA256: suspended.Manifest.SHA256()}}}
	runCheckpointDelete(t, fleet, c)
	return q, add, st
}

func stopTeardownWarm(t *testing.T, base string, suspended SuspendResult, resumed ResumeResult, stopID string, exitAt time.Time) PersistentStatus {
	t.Helper()
	id := resumed.Runtime.OperationID
	stageCheckpointCapture(t, base, suspended.Manifest)
	proof := checkpoint.ExitProof{Runtime: resumed.Runtime, ExitedAt: exitAt}
	proof.ReceiptSHA256 = snapshotHash(struct {
		Manifest string
		Runtime  checkpoint.RuntimeIdentity
		ExitedAt time.Time
	}{resumed.Command.ManifestSHA256, resumed.Runtime, exitAt})
	store, err := openTestOwnedCheckpointStore(filepath.Join(base, "checkpoint-artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.RecordResumeExit(context.Background(), suspended.Manifest.CheckpointID, resumed.Command.ManifestSHA256, resumed.Command.ResumeIdentity(), proof)
	store.Close()
	if err != nil {
		t.Fatal(err)
	}
	record := func(phase string, evidence ShutdownEvidence) error {
		inventoryJSON(t, base, "persistent-shutdown/"+id+"."+phase+".json", shutdownRecord{Version: 1, Phase: phase, Evidence: evidence})
		return nil
	}
	st := resumed.Status
	ev := ShutdownEvidence{Version: 1, StopOperationID: stopID, StartOperationID: id, StartCommandSHA256: st.CommandSHA256, GuestBootID: st.GuestBootID}
	record("intent", ev)
	ev, err = (&teardownShutdown{}).Shutdown(context.Background(), ev, record)
	if err != nil {
		t.Fatal(err)
	}
	st.Shutdown = &ev
	st.State = "stopped"
	st.StoppedAt = &exitAt
	st.Evidence.CleanupVerified = true
	if !checkpointStoppedMatches(st, resumed) {
		t.Fatal("invalid stopped fixture")
	}
	prefix := "persistent-checkpoints/" + id
	inventoryJSON(t, base, prefix+".resume-exited.json", proof)
	inventoryJSON(t, base, prefix+".checkpoint-stop-intent.json", checkpointStopIntent{Version: 1, StopOperationID: stopID, Runtime: resumed.Runtime})
	inventoryJSON(t, base, prefix+".checkpoint-stopped.json", st)
	return st
}

func TestTeardownWarmStop(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned inventory fixture")
	}
	q, _, st := teardownWarmFixture(t, false)
	ctx := context.Background()
	if _, err := InspectRecoveryInventory(ctx, q); err == nil {
		t.Fatal("accepted warm stop for registration")
	}
	g, err := InspectTeardownInventory(ctx, q)
	if err != nil || g.SHA256() == "" {
		t.Fatalf("teardown refused warm stop: %v", err)
	}
	owner := q.Owners[0].OwnerOperationID
	base := filepath.Join(q.FleetProfile.Workspace, "fleet", owner)
	prefix := "persistent-checkpoints/" + st.OperationID
	for _, path := range []string{prefix + teardownStopIntent, prefix + teardownStopped, prefix + ".resume-exited.json", "persistent-shutdown/" + st.OperationID + ".request.json", "checkpoint-deletions/completed.json"} {
		t.Run("missing "+path, func(t *testing.T) {
			name := filepath.Join(base, path)
			raw, err := os.ReadFile(name)
			deletedPairCheck(t, err)
			deletedPairCheck(t, os.Remove(name))
			t.Cleanup(func() { deletedPairCheck(t, os.WriteFile(name, raw, 0600)) })
			before := deletedOwnerTree(t, q.FleetProfile.Workspace)
			if _, err := InspectTeardownInventory(ctx, q); err == nil {
				t.Fatal("accepted incomplete warm stop")
			}
			if before != deletedOwnerTree(t, q.FleetProfile.Workspace) {
				t.Fatal("reader changed incomplete evidence")
			}
		})
	}
	for _, tc := range []string{"intent runtime", "stop operation", "exit time", "orphan stop", "status identity"} {
		t.Run(tc, func(t *testing.T) {
			var intent checkpointStopIntent
			readInventoryRecord(t, filepath.Join(base, prefix+teardownStopIntent), &intent)
			fake := st
			name := filepath.Join(base, prefix+teardownStopped)
			var value any = &fake
			switch tc {
			case "intent runtime", "stop operation":
				name = filepath.Join(base, prefix+teardownStopIntent)
				if tc == "intent runtime" {
					intent.Runtime.PID++
				} else {
					intent.StopOperationID = strings.Repeat("3", 32)
				}
				value = &intent
			case "exit time":
				when := st.StoppedAt.Add(time.Nanosecond)
				fake.StoppedAt = &when
			case "orphan stop":
				name = filepath.Join(base, "persistent-checkpoints", strings.Repeat("1", 32)+teardownStopped)
			case "status identity":
				fake.Evidence.RuntimeUID++
			}
			raw, err := os.ReadFile(name)
			if tc == "orphan stop" {
				if !os.IsNotExist(err) {
					t.Fatal("expected unused path")
				}
				t.Cleanup(func() { deletedPairCheck(t, os.Remove(name)) })
			} else {
				deletedPairCheck(t, err)
				t.Cleanup(func() { deletedPairCheck(t, os.WriteFile(name, raw, 0600)) })
			}
			deletedPairWrite(t, name, value)
			if _, err := InspectTeardownInventory(ctx, q); err == nil {
				t.Fatal("accepted altered warm stop")
			}
		})
	}

}

// MixedTeardownFixture exposes only the test workspace to external drain tests.
func MixedTeardownFixture(t *testing.T) RecoveryInventoryRequest {
	q, add, _ := teardownWarmFixture(t, true)
	addOrdinaryTeardownPair(t, &q, add)
	return q
}
func TestTeardownWarmMixed(t *testing.T) {
	q := MixedTeardownFixture(t)
	before := deletedOwnerTree(t, q.FleetProfile.Workspace)
	graph, err := InspectTeardownInventory(t.Context(), q)
	if err != nil {
		t.Fatalf("mixed teardown refused: %+v", err)
	}
	bindings, _, _ := RebootNodeHeldBindings(graph)
	if graph.Version != 2 || len(bindings) != 2 || len(graph.Owners) != 4 || len(RebootRestoreBindings(graph)) != 2 {
		t.Fatal("mixed graph incomplete")
	}
	again, err := InspectTeardownInventory(t.Context(), q)
	if err != nil || graph.SHA256() != again.SHA256() {
		t.Fatal("unstable teardown", err)
	}
	if _, err := InspectRecoveryInventory(t.Context(), q); err == nil {
		t.Fatal("mixed teardown accepted for registration")
	}
	if before != deletedOwnerTree(t, q.FleetProfile.Workspace) {
		t.Fatal("changed retained evidence")
	}
}

func TestTeardownInventoryInstallerLock(t *testing.T) {
	q := MixedTeardownFixture(t)
	ctx := t.Context()
	parent := q.Root.AllowedParent.Path
	held, err := os.Open(parent)
	deletedPairCheck(t, err)
	defer held.Close()
	contender, err := os.Open(parent)
	deletedPairCheck(t, err)
	defer contender.Close()
	if _, err := InspectTeardownInventoryLocked(ctx, q, held); !errors.Is(err, ErrBusy) {
		t.Fatal("unlocked installer descriptor", err)
	}
	deletedPairCheck(t, unix.Flock(int(contender.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	deletedPairCheck(t, unix.Flock(int(contender.Fd()), unix.LOCK_UN))
	deletedPairCheck(t, unix.Flock(int(held.Fd()), unix.LOCK_SH|unix.LOCK_NB))
	if _, err := InspectTeardownPreviewLocked(ctx, q, held); !errors.Is(err, ErrBusy) {
		t.Fatal("shared installer descriptor", err)
	}
	deletedPairCheck(t, unix.Flock(int(contender.Fd()), unix.LOCK_SH|unix.LOCK_NB))
	deletedPairCheck(t, unix.Flock(int(contender.Fd()), unix.LOCK_UN))
	deletedPairCheck(t, unix.Flock(int(held.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	if _, err := InspectTeardownInventory(ctx, q); !errors.Is(err, ErrBusy) {
		t.Fatal("uncoordinated read", err)
	}
	if _, err := InspectTeardownInventoryLocked(ctx, q, contender); !errors.Is(err, ErrBusy) {
		t.Fatal("competing reader", err)
	}
	g, err := InspectTeardownInventoryLocked(ctx, q, held)
	if err != nil || !g.Valid() {
		t.Fatal("borrowed lock refused", err)
	}
	other, err := unix.Open(q.FleetProfile.Workspace, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	deletedPairCheck(t, err)
	wrong := os.NewFile(uintptr(other), parent)
	defer wrong.Close()
	if _, err := InspectTeardownInventoryLocked(ctx, q, wrong); err == nil {
		t.Fatal("accepted wrong descriptor with same name")
	}
	v3 := q
	v3.Version = 3
	var refusal *RebootVersionRefusal
	if _, err := InspectTeardownInventoryLocked(ctx, v3, nil); !errors.As(err, &refusal) {
		t.Fatal("version gate", err)
	}
	if err := unix.Flock(int(contender.Fd()), unix.LOCK_SH|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal("read dropped or downgraded installer lock", err)
	}
}
