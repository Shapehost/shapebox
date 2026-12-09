//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This fixture builds real collected store metadata and protected lifecycle
// records. It does not claim a guest launch: runtime observations are fixtures.
func coldOriginManagerFixture(t *testing.T) (Profile, *CheckpointColdOrigin) {
	t.Helper()
	f, dc := coldDisposalFleetFixture(t)
	c := dc.Cold
	c.MachineCommandSHA256 = strings.Repeat("6", 64)
	source := c.Abort.Command.Resume.Manifest
	sourcePath := filepath.Join(f.dir, source.Source.DiskOwnerOperationID)
	target := filepath.Join(f.dir, c.Identity.OperationID)
	if e := os.Mkdir(target, 0700); e != nil {
		t.Fatal(e)
	}
	shape := source.Resources
	p := Profile{Workspace: target, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	_, r := coldRecoveryFixture()
	r.Command = c
	r.Status.OperationID = c.Identity.OperationID
	r.Status.CommandSHA256 = c.SHA256()
	r.Status.ProfileSHA256 = profileHash(p)
	r.Status.StartedAt = c.IssuedAt.Add(time.Second)
	r.Status.RuntimeProfile = &shape
	r.Status.RuntimeProfileSHA256 = shape.SHA256()
	r.Runtime = checkpointRuntimeFixture(c.Identity.OperationID, c.SHA256(), source.Compatibility.HostBootID)
	r.CurrentCompatibility = source.Compatibility
	r.CompletedAt = r.Status.StartedAt.Add(time.Second)
	if !r.ValidFor(c) {
		t.Fatal("cold result fixture")
	}
	dir, _ := checkpointDirectory(target, "checkpoint-cold-recovery")
	prep := checkpointColdPrepared{Version: 1, CommandSHA256: c.SHA256(), ProfileSHA256: profileHash(p), Disks: checkpointColdDisks{Root: retainedDiskSeal{SHA256: source.Artifacts.Root.SHA256, Bytes: source.Artifacts.Root.Bytes, Device: 1, Inode: 2}, Data: retainedDiskSeal{SHA256: source.Artifacts.Data.SHA256, Bytes: source.Artifacts.Data.Bytes, Device: 1, Inode: 3}}}
	for n, v := range map[string]any{"intent.json": c, "prepared.json": prep, "launch.json": prep, "completed.json": r} {
		if e := writeExclusive(dir, n, v); e != nil {
			t.Fatal(e)
		}
	}
	pd, _ := checkpointDirectory(target, "persistent")
	stopped := r.Status
	stopped.State = "stopped"
	end := r.CompletedAt.Add(time.Second)
	stopped.StoppedAt = &end
	stopped.Evidence.CleanupVerified = true
	for n, v := range map[string]any{c.Identity.OperationID + ".started.json": r.Status, c.Identity.OperationID + ".stopped.json": stopped} {
		if e := writeExclusive(pd, n, v); e != nil {
			t.Fatal(e)
		}
	}
	sd := filepath.Join(sourcePath, "persistent-checkpoints")
	for n, v := range map[string]any{c.Abort.Command.Resume.Identity.OperationID + ".cold-claim.json": c, c.Abort.Command.Resume.Identity.OperationID + ".cold-completed.json": r} {
		if e := writeExclusive(sd, n, v); e != nil {
			t.Fatal(e)
		}
	}
	owner := f.managers[source.Source.DiskOwnerOperationID]
	if owner == nil || owner.p.Workspace != sourcePath {
		t.Fatal("cold origin source manager fixture")
	}
	store, e := owner.openTestOwnedCheckpointStore() // borrows the source manager's owner lock
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.Retire(context.Background(), source.CheckpointID, source.SHA256()); e != nil {
		t.Fatal(e)
	}
	_, e = store.Collect(context.Background(), source.CheckpointID, source.SHA256())
	store.Close()
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{"checkpoint-captures", "persistent-disks"} {
		if _, e = checkpointDirectory(sourcePath, n); e != nil {
			t.Fatal(e)
		}
	}
	relative := filepath.Join("checkpoint-captures", source.CheckpointID)
	plan := checkpointCleanupFiles{Version: 1, RelativeDirectory: relative, Directory: ObjectIdentity{Device: 1, Inode: 1}}
	for _, item := range []struct {
		name string
		a    checkpoint.Artifact
	}{{checkpoint.DataFileName, source.Artifacts.Data}, {checkpoint.MemoryFileName, source.Artifacts.Memory}, {checkpoint.RootFileName, source.Artifacts.Root}, {checkpoint.StateFileName, source.Artifacts.State}} {
		plan.Files = append(plan.Files, checkpointCleanupFile{Name: item.name, Artifact: item.a, Mode: 0600, Object: ObjectIdentity{Device: 1, Inode: uint64(len(plan.Files) + 2)}})
	}
	plans, _ := checkpointDirectory(sourcePath, "checkpoint-cleanup-files")
	if e = writeExclusive(plans, snapshotHash(relative)+".json", plan); e != nil {
		t.Fatal(e)
	}
	pd, _ = checkpointDirectory(sourcePath, "persistent")
	start := observationFixture()
	start.OperationID = source.Source.StartOperationID
	start.CommandSHA256 = source.Source.StartCommandSHA256
	start.ProfileSHA256 = source.Source.ProfileSHA256
	start.StartedAt = source.CreatedAt
	start.RuntimeProfile = &shape
	start.RuntimeProfileSHA256 = shape.SHA256()
	if e = writeExclusive(pd, start.OperationID+".started.json", start); e != nil {
		t.Fatal(e)
	}
	cleanup := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("7", 32), MachineID: source.Source.MachineID, NodeID: source.Source.NodeID, NodeGenerationSHA256: c.Identity.NodeGenerationSHA256, StartOperationID: source.Source.StartOperationID, StartCommandSHA256: source.Source.StartCommandSHA256, DiskOwnerOperationID: source.Source.DiskOwnerOperationID, ProfileSHA256: source.Source.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: source.CheckpointID, ManifestSHA256: source.SHA256()}}, Abort: &c.Abort, Cold: &r}
	now := end.Add(time.Second)
	deleted := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: cleanup.StartOperationID, CommandSHA256: cleanup.StartCommandSHA256, DeleteOperationID: cleanup.OperationID, ProfileSHA256: cleanup.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}
	result := CheckpointCleanupResult{Version: 1, Command: cleanup, Deleted: deleted, CompletedAt: now, ArtifactsRemoved: true}
	if !result.ValidFor(cleanup) {
		t.Fatal("cleanup fixture")
	}
	cd, _ := checkpointDirectory(sourcePath, "checkpoint-deletions")
	for n, v := range map[string]any{"intent.json": cleanup, "completed.json": result} {
		if e = writeExclusive(cd, n, v); e != nil {
			t.Fatal(e)
		}
	}
	a := &CheckpointColdOrigin{Version: 1, ColdOperationID: c.Identity.OperationID, ColdCommandSHA256: c.SHA256(), ColdMachineCommandSHA256: c.MachineCommandSHA256, ColdResultSHA256: snapshotHash(r), ColdGeneration: c.Identity.MachineGeneration, TargetProfileSHA256: profileHash(p), SourceDiskOwnerOperationID: source.Source.DiskOwnerOperationID, SourceCleanupOperationID: cleanup.OperationID, SourceCleanupSHA256: snapshotHash(result)}
	if _, e = resolveColdOrigin(context.Background(), target, a); e != nil {
		t.Fatal("complete origin fixture", e)
	}
	return p, a
}

func TestColdOriginResolvesCollectedReceiptsAndRejectsDebt(t *testing.T) {
	for _, kind := range []string{"valid", "debt", "wrong-owner", "wrong-generation", "changed-result", "missing-anchor", "foreign-store"} {
		t.Run(kind, func(t *testing.T) {
			p, a := coldOriginManagerFixture(t)
			switch kind {
			case "debt":
				os.Remove(filepath.Join(filepath.Dir(p.Workspace), a.SourceDiskOwnerOperationID, "checkpoint-deletions", "completed.json"))
			case "wrong-owner":
				a.ColdOperationID = strings.Repeat("2", 32)
			case "wrong-generation":
				a.ColdGeneration++
			case "changed-result":
				a.ColdResultSHA256 = strings.Repeat("2", 64)
			case "missing-anchor":
				a = nil
			case "foreign-store":
				if e := os.WriteFile(filepath.Join(filepath.Dir(p.Workspace), a.SourceDiskOwnerOperationID, "checkpoint-artifacts", "unknown"), []byte("held"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			e := checkColdOrigin(context.Background(), p.Workspace, profileHash(p), a)
			if (e == nil) != (kind == "valid") {
				t.Fatalf("%s: %v", kind, e)
			}
		})
	}
}

func coldOriginRestartRecord(t *testing.T, p Profile, a *CheckpointColdOrigin) restartRecord {
	t.Helper()
	var predecessor PersistentStatus
	if err := execRead(filepath.Join(p.Workspace, "persistent", a.ColdOperationID+".stopped.json"), &predecessor); err != nil || predecessor.StoppedAt == nil {
		t.Fatal("stopped predecessor fixture", err)
	}
	spec := RestartSpec{OperationID: strings.Repeat("2", 32), CommandSHA256: strings.Repeat("3", 64), PreviousOperationID: a.ColdOperationID, PreviousCommandSHA256: a.ColdCommandSHA256, DiskOwnerOperationID: a.ColdOperationID, Generation: a.ColdGeneration + 1, ColdOrigin: a}
	r := restartRecord{Version: 1, Scope: "persistent_linux_restart", Spec: spec, ProfileSHA256: profileHash(p), RuntimeProfile: p.RuntimeProfile, RuntimeProfileSHA256: p.RuntimeProfileSHA256, Root: retainedDiskSeal{SHA256: strings.Repeat("4", 64), Bytes: 1, Device: 1, Inode: 2}, Data: retainedDiskSeal{SHA256: strings.Repeat("5", 64), Bytes: 1, Device: 1, Inode: 3}, PreparedAt: predecessor.StoppedAt.Add(time.Second)}
	if !r.valid() {
		t.Fatal("restart fixture")
	}
	for _, v := range []struct{ id, suffix string }{{spec.OperationID, ".intent.json"}, {spec.OperationID, ".prepared.json"}, {spec.PreviousOperationID, ".successor.json"}, {spec.PreviousOperationID, ".retired.json"}, {spec.OperationID, ".launch.json"}} {
		if e := writeRestartPhase(p.Workspace, v.id+v.suffix, r); e != nil {
			t.Fatal(e)
		}
	}
	return r
}
func TestColdOriginRestartUsesActualGenerationAndComposesExitHistory(t *testing.T) {
	p, a := coldOriginManagerFixture(t)
	r := coldOriginRestartRecord(t, p, a)
	lineage, e := readRestartLineage(p.Workspace)
	if e != nil || len(lineage.Records) != 1 {
		t.Fatal("cold generation root", e)
	}
	// A separately decoded copy must compare by value, not pointer identity.
	copyAnchor := *a
	copyRecord := r
	copyRecord.Spec.ColdOrigin = &copyAnchor
	if !sameRestartRecord(r, copyRecord) {
		t.Fatal("anchor pointer identity used")
	}
	h := CheckpointDrainHistory{Operations: map[string]CheckpointDrainedOperation{r.Spec.OperationID: {CommandSHA256: r.Spec.CommandSHA256, ProfileSHA256: profileHash(p), StartedAt: r.PreparedAt, ExitedAt: r.PreparedAt.Add(time.Second)}}, DiskOwnerOperationID: a.ColdOperationID, ProfileSHA256: profileHash(p)}
	result := CheckpointCleanupResult{CompletedAt: r.PreparedAt.Add(2 * time.Second)}
	if e = addCollectedPredecessors(context.Background(), p.Workspace, checkpointProjection{}, result, &h); e != nil {
		t.Fatal("compose checkpoint exit with cold stopped", e)
	}
	if len(h.Operations) != 2 || h.Operations[a.ColdOperationID].CommandSHA256 != a.ColdCommandSHA256 {
		t.Fatal("lost genuine cold interval")
	}
	// A source collection receipt cannot supply a missing genuine stopped parent.
	if e = os.Remove(filepath.Join(p.Workspace, "persistent", a.ColdOperationID+".stopped.json")); e != nil {
		t.Fatal(e)
	}
	if _, e = readRestartLineage(p.Workspace); e == nil {
		t.Fatal("missing stopped cold predecessor accepted")
	}
}

func TestColdOriginFleetRejectsForeignAnchorBeforeAlias(t *testing.T) {
	f := fleetTestFixture(t)
	owner := strings.Repeat("4", 32)
	previous := fleetTestRoute(t, f, owner, owner)
	fleetTestTerminal(t, f.managers[owner], previous, true)
	a, _, _ := coldOriginFixture()
	a.ColdOperationID = owner
	spec := RestartSpec{OperationID: strings.Repeat("2", 32), CommandSHA256: strings.Repeat("3", 64), PreviousOperationID: owner, PreviousCommandSHA256: previous.CommandSHA256, DiskOwnerOperationID: owner, Generation: a.ColdGeneration + 1, ColdOrigin: &a}
	before, e := os.ReadDir(f.dir)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.RestartProfile(context.Background(), spec, "isolated_no_nic", nil); e == nil {
		t.Fatal("foreign anchor accepted")
	}
	after, e := os.ReadDir(f.dir)
	if e != nil {
		t.Fatal(e)
	}
	if len(after) != len(before) {
		t.Fatal("invalid origin changed fleet inventory")
	}
	if _, e = os.Lstat(filepath.Join(f.dir, spec.OperationID+".json")); !os.IsNotExist(e) {
		t.Fatal("invalid origin reserved successor", e)
	}
}
