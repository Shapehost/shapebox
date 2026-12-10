package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func coldDisposalFleetFixture(t *testing.T, runtimeIdentity ...bool) (*PersistentFleet, CheckpointColdDisposalCommand) {
	t.Helper()
	parent := os.Getenv("SHAPEBOX_CHECKPOINT_TEST_PARENT")
	if parent == "" {
		var e error
		parent, e = os.UserHomeDir()
		if e != nil {
			t.Fatal(e)
		}
	}
	dir, e := os.MkdirTemp(parent, ".cold-disposal-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	owner := strings.Repeat("a", 32)
	requested := []string{filepath.Join(dir, owner)}
	if len(runtimeIdentity) == 1 && runtimeIdentity[0] {
		requested = append(requested, "fleet-runtime-identity")
	}
	m, a := prelaunchManagerFixture(t, requested...)
	abort, e := m.abortCheckpoint(context.Background(), a, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return a.Resume.CurrentCompatibility, nil
	})
	if e != nil {
		t.Fatal(e)
	}
	cold, _ := coldRecoveryFixture()
	cold.Abort = abort
	cold.Identity.MachineGeneration = a.Resume.Identity.MachineGeneration + 1
	cold.IssuedAt = abort.CompletedAt
	c := CheckpointColdDisposalCommand{Version: 1, OperationID: strings.Repeat("5", 32), Cold: cold, IssuedAt: cold.IssuedAt}
	base := m.p
	base.Workspace = dir
	f := &PersistentFleet{ctx: context.Background(), p: base, dir: dir, limits: FleetLimits{UIDBase: 61001, GIDBase: 61001}, managers: map[string]*PersistentManager{owner: m}}
	v := fleetEntry{Version: 1, OperationID: owner, Owner: owner, CommandSHA256: a.Resume.Manifest.Source.StartCommandSHA256, ProfileSHA256: profileHash(base), RuntimeProfile: m.p.RuntimeProfile, RuntimeProfileSHA256: m.p.RuntimeProfileSHA256, RuntimeUID: 61001, RuntimeGID: 61001, NetworkMode: "isolated_no_nic"}
	if e = writeExclusive(dir, owner+".json", v); e != nil {
		t.Fatal(e)
	}
	if !c.Valid() {
		t.Fatal("disposal fixture")
	}
	return f, c
}
func disposalObserve(c CheckpointColdDisposalCommand) func(context.Context, Profile) (checkpoint.Compatibility, error) {
	return func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return c.Cold.Abort.Command.Resume.Manifest.Compatibility, nil
	}
}
func TestCheckpointColdDisposalBeforeClaimFencesLiveCommand(t *testing.T) {
	f, c := coldDisposalFleetFixture(t)
	result, e := f.disposeCheckpointCold(context.Background(), c, disposalObserve(c))
	if e != nil || !result.ValidFor(c) || result.TargetAllocated {
		t.Fatal("dispose before claim", e)
	}
	replay, e := f.disposeCheckpointCold(context.Background(), c, disposalObserve(c))
	if e != nil || snapshotHash(replay) != snapshotHash(result) {
		t.Fatal("replay", e)
	}
	looked, found, e := f.LookupCheckpointColdDisposal(context.Background(), c)
	if e != nil || !found || snapshotHash(looked) != snapshotHash(result) {
		t.Fatal("lookup", e)
	}
	if _, e = f.ColdRecoverCheckpoint(context.Background(), c.Cold); e == nil {
		t.Fatal("old command bypassed source fence")
	}
	if _, e = os.Lstat(filepath.Join(f.dir, c.Cold.Identity.OperationID)); !os.IsNotExist(e) {
		t.Fatal("disposal allocated absent target", e)
	}
	source := c.Cold.Abort.Command.Resume.Manifest
	store, e := checkpoint.OpenReader(filepath.Join(f.dir, source.Source.DiskOwnerOperationID, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	if _, e = store.Verify(context.Background(), source.CheckpointID, source.SHA256()); e != nil {
		t.Fatal("source changed", e)
	}
}
func TestCheckpointColdDisposalRejectsOldBootAndCanceledWithoutFence(t *testing.T) {
	for _, kind := range []string{"oldboot", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			f, c := coldDisposalFleetFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			observe := func(context.Context, Profile) (checkpoint.Compatibility, error) {
				r := c.Cold.Abort.Command.Resume.Manifest.Compatibility
				if kind == "oldboot" {
					r.HostBootID = "11234567-89ab-cdef-0123-456789abcdee"
				} else {
					cancel()
				}
				return r, nil
			}
			if _, e := f.disposeCheckpointCold(ctx, c, observe); e == nil {
				t.Fatal("unsafe disposal")
			}
			if _, e := os.Lstat(filepath.Join(f.dir, c.Cold.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-checkpoints", c.Cold.Identity.OperationID+".cold-disposal-intent.json")); !os.IsNotExist(e) {
				t.Fatal("failed proof wrote fence", e)
			}
		})
	}
}
