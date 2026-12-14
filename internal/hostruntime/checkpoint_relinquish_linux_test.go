//go:build linux

package hostruntime

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// A relinquished source also has no resume claim. That must never make
// it an ordinary suspended runtime or authorize its deletion.
func TestRelinquishedSourceRefusesOrdinaryProjectionAndCleanup(t *testing.T) {
	q, suspended, resume, _, _ := inventoryCheckpointFixtureClaim(t, nil, false, false)
	ctx := t.Context()
	fleet := &PersistentFleet{ctx: ctx, p: q.FleetProfile, dir: filepath.Join(q.FleetProfile.Workspace, "fleet"), limits: q.FleetLimits}
	if err := os.Remove(filepath.Join(fleet.dir, resume.Command.Identity.OperationID+".json")); err != nil {
		t.Fatal(err)
	}
	entries, err := fleet.entries()
	if err != nil {
		t.Fatal(err)
	}
	src := suspended.Command.Source
	p := fleet.ownerProfile(entries[src.DiskOwnerOperationID])
	m := suspended.Manifest
	stageCheckpointCapture(t, p.Workspace, m)
	c := CheckpointCleanupCommand{
		Version: 1, OperationID: strings.Repeat("7", 32), MachineID: src.MachineID, NodeID: src.NodeID,
		NodeGenerationSHA256: src.NodeGenerationSHA256, StartOperationID: src.StartOperationID,
		StartCommandSHA256: src.StartCommandSHA256, DiskOwnerOperationID: src.DiskOwnerOperationID,
		ProfileSHA256: src.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256()}},
	}
	before, err := readCheckpointProjection(ctx, p)
	if err != nil || !checkpointCleanupMatches(c, p, before) {
		t.Fatal("ordinary source not eligible for cleanup", err)
	}
	mgr := &PersistentManager{ctx: ctx, p: p}
	if status, err := mgr.LookupSuspended(ctx, src.StartOperationID); err != nil || !status.Valid() {
		t.Fatal("missing initial suspended source", err)
	}
	if _, err := InspectRecoveryInventory(ctx, q); err != nil {
		t.Fatal("initial recovery inventory", err)
	}
	// A retained manager skips checkpointOpenLocked on receipt replay.
	mgr.lock, err = persistentProfileLock(p)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.releaseLock()
	retained := retainSuspendedSource(t, mgr, m)
	if replay, err := mgr.Suspend(ctx, suspended.Command); err != nil || !replay.ValidFor(suspended.Command) || replay.Manifest.SHA256() != m.SHA256() {
		t.Fatal("ordinary retained replay", err)
	}
	store, err := mgr.openTestOwnedCheckpointStore()
	if err != nil {
		t.Fatal(err)
	}
	prior := before.owners[src.SuspendOperationID]
	r := checkpoint.Relinquishment{
		CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), DurableManifestSHA256: strings.Repeat("3", 64),
		OperationID: strings.Repeat("8", 32), CommandSHA256: strings.Repeat("4", 64), NodeGenerationSHA256: src.NodeGenerationSHA256,
		PriorOwnershipSHA256: checkpoint.OwnershipSHA256(prior), RuntimeAbsenceSHA256: strings.Repeat("5", 64),
	}
	owner, err := store.Relinquish(ctx, r)
	store.Close()
	if err != nil || owner.Version != 4 || owner.Phase != "relinquished" || !owner.ValidFor(m) {
		t.Fatal("relinquish source", err)
	}
	if _, err := readCheckpointProjection(ctx, p); !errors.Is(err, ErrRecoveryRequired) {
		t.Error("ordinary projection accepted relinquishment", err)
	}
	if status, err := mgr.LookupSuspended(ctx, src.StartOperationID); !errors.Is(err, ErrRecoveryRequired) || status.Valid() {
		t.Error("relinquished source reported suspended", err)
	}
	if replay, err := mgr.Suspend(ctx, suspended.Command); !errors.Is(err, ErrRecoveryRequired) || replay.ValidFor(suspended.Command) {
		t.Error("retained manager replayed ordinary suspend after relinquishment", err)
	}
	if result, err := mgr.CleanupCheckpoint(ctx, c); !errors.Is(err, ErrRecoveryRequired) || result.ValidFor(c) {
		t.Error("ordinary cleanup did not refuse", err)
	}
	if _, err := os.Lstat(filepath.Join(p.Workspace, "checkpoint-deletions")); !errors.Is(err, os.ErrNotExist) {
		t.Error("ordinary cleanup staged a deletion", err)
	}
	if retained.stops != 0 || mgr.session != retained {
		t.Fatal("ordinary cleanup disturbed the retained source")
	}
	mgr.releaseLock()
	name := "fleet/" + src.DiskOwnerOperationID + "/checkpoint-artifacts/" + m.CheckpointID + ".ownership.json"
	expectCheckpointHistory(t, q, name, RecoveryRefusalCheckpointExportHistory)
}
