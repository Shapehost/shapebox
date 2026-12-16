//go:build linux

package hostruntime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestbootstrap"
)

// The inventory launch fixture uses tiny disk files. Give them enough
// space for the scripted shutdown's two filesystem proofs. This exercises
// the stop journal, not a real guest or an ext4 inspection.
const teardownDiskBytes = 32768

type teardownShutdown struct{ fakePersistent }

func (*teardownShutdown) Shutdown(ctx context.Context, e ShutdownEvidence, record func(string, ShutdownEvidence) error) (ShutdownEvidence, error) {
	out, err := (&scriptedShutdown{script: "graceful-filesystems"}).Shutdown(ctx, e, record)
	if err == nil {
		out.RootFilesystem.FilesystemBytes, out.DataFilesystem.FilesystemBytes = teardownDiskBytes, teardownDiskBytes
	}
	return out, err
}

func resizeTeardownDisks(t *testing.T, q RecoveryInventoryRequest, owner, id string) {
	t.Helper()
	resizeInventoryDisks(t, q, owner, id, teardownDiskBytes)
}

func resizeInventoryDisks(t *testing.T, q RecoveryInventoryRequest, owner, id string, size int64) PersistentOwnership {
	t.Helper()
	ws := filepath.Join(q.FleetProfile.Workspace, "fleet", owner)
	jail := filepath.Join(ws, "persistent-disks", id, "jails/firecracker", id, "root")
	for _, disk := range []string{"root.ext4", "data.ext4"} {
		deletedPairCheck(t, os.Truncate(filepath.Join(jail, disk), size))
	}
	var p PersistentOwnership
	readInventoryRecord(t, filepath.Join(ws, "persistent-ownership", id+".prepared.json"), &p)
	p.RootSize, p.DataSize = size, size
	writeTeardownPreparation(t, ws, p)
	return p
}

func writeTeardownPreparation(t *testing.T, ws string, p PersistentOwnership) {
	t.Helper()
	prefix := filepath.Join(ws, "persistent-ownership", p.OperationID)
	var launch LaunchedOwnership
	readInventoryRecord(t, prefix+".launched.json", &launch)
	sum, err := p.SHA256()
	deletedPairCheck(t, err)
	launch.PreparedSHA256 = sum
	if launch.LaunchedAt.Before(p.PreparedAtUTC) {
		launch.LaunchedAt = p.PreparedAtUTC
	}
	deletedPairWrite(t, prefix+".prepared.json", p)
	deletedPairWrite(t, prefix+".launched.json", launch)
}

func teardownMachine(t *testing.T, q RecoveryInventoryRequest, id string) *PersistentManager {
	t.Helper()
	p := q.FleetProfile
	p.Workspace = filepath.Join(p.Workspace, "fleet", id)
	var start PersistentStatus
	readInventoryRecord(t, filepath.Join(p.Workspace, "persistent", id+".started.json"), &start)
	p.UID, p.GID = start.Evidence.RuntimeUID, start.Evidence.RuntimeUID
	p.PersistentNetworkMode = start.NetworkMode
	return &PersistentManager{ctx: t.Context(), p: p, active: start, session: &teardownShutdown{}}
}

// addOrdinaryTeardownPair may share the same root with a warm source.
func addOrdinaryTeardownPair(t *testing.T, q *RecoveryInventoryRequest, add func(string, string, uint32) PersistentOwnership, restarts ...string) string {
	t.Helper()
	id := fmt.Sprintf("%032x", 101)
	q.Owners = append(q.Owners, RecoveryOwnerClaim{id, strings.Repeat("d", 32), fmt.Sprintf("%032x", 102)})
	add(id, id, 65537)
	resizeTeardownDisks(t, *q, id, id)
	m := teardownMachine(t, *q, id)
	stopped, err := m.StopAuthorized(t.Context(), id, m.active.CommandSHA256, fmt.Sprintf("%032x", 103))
	deletedPairCheck(t, err)
	fork := addDeletedTeardownFork(t, q, add, stopped, restarts...)
	_, err = m.Delete(t.Context(), id, stopped.CommandSHA256, fmt.Sprintf("%032x", 104))
	deletedPairCheck(t, err)
	return fork
}

// Capture before cleanup, clone the real pair through the restore writer's
// clone helper, and use the production stop and delete paths for the fork
// and the snapshot. The launch records come from inventoryFixture.
func addDeletedTeardownFork(t *testing.T, q *RecoveryInventoryRequest, add func(string, string, uint32) PersistentOwnership, source PersistentStatus, restarts ...string) string {
	t.Helper()
	root := q.FleetProfile.Workspace
	var route fleetEntry
	readInventoryRecord(t, filepath.Join(root, "fleet", source.OperationID+".json"), &route)
	p := q.FleetProfile
	p.Workspace = filepath.Join(root, "fleet", route.Owner)
	p.UID, p.GID, p.PersistentNetworkMode = route.RuntimeUID, route.RuntimeGID, route.NetworkMode
	uid, offset := uint32(65538), 200
	c := snapshotTestCommand()
	if source.OperationID != route.Owner {
		uid, offset = 65539, 300
	}
	op := func(n int) string { return fmt.Sprintf("%032x", offset+n) }
	for _, claim := range q.Owners {
		if claim.OwnerOperationID == route.Owner {
			c.ProjectID, c.SourceMachineID = claim.ProjectID, claim.MachineID
		}
	}
	c.SnapshotID, c.OperationID, c.SourceAssignmentID = op(1), op(2), op(3)
	if source.OperationID != route.Owner {
		var resumed ResumeResult
		readInventoryRecord(t, filepath.Join(p.Workspace, checkpointJournalName, source.OperationID+".resumed.json"), &resumed)
		target := resumed.Command.Identity
		c.SourceGeneration, c.SourceAssignmentID, c.SourceAssignmentEpoch = target.MachineGeneration, target.AssignmentID, target.AssignmentEpoch
		c.ArtifactPolicyID = resumed.Command.Manifest.Source.ArtifactPolicyID
	}
	c.SourceNodeID, c.SourceNodeGenerationSHA256, c.QualifiedProfileSHA256 = q.NodeID, q.OldGeneration.SHA256(), q.OldGeneration.ProfileSHA256
	c.SourceStartOperationID, c.SourceStartCommandSHA256, c.DiskOwnerOperationID = source.OperationID, source.CommandSHA256, route.Owner
	c.StopOperationID, c.ShutdownEvidenceSHA256 = source.Shutdown.StopOperationID, ShutdownEvidenceSHA256(*source.Shutdown)
	c.RuntimeProfile, c.RuntimeProfileSHA256 = route.RuntimeProfile, route.RuntimeProfileSHA256
	c.InitrdSHA256, c.KernelSHA256, c.RootFSSHA256, c.DataDiskSHA256 = p.Initrd.SHA256, p.Kernel.SHA256, p.RootFS.SHA256, p.DataDisk.SHA256
	c.IssuedAt = time.Now().UTC()
	record := captureTeardownPair(t, root, p, c)
	manifest := record.Manifest
	id := op(4)
	q.Owners = append(q.Owners, RecoveryOwnerClaim{id, c.ProjectID, op(5)})
	prep := add(id, id, uid)
	spec := SnapshotRestoreSpec{SnapshotID: c.SnapshotID, ManifestSHA256: manifest.SHA256(), ProjectID: c.ProjectID, OperationID: id, CommandSHA256: snapshotHash(id), NetworkMode: prep.NetworkMode, RuntimeProfile: c.RuntimeProfile,
		Identity: guestbootstrap.RestoreIdentity{Version: guestbootstrap.Version, SnapshotID: c.SnapshotID, MachineID: op(5), OperationID: id, Nonce: snapshotHash(op(6))}}
	m := launchTeardownFork(t, *q, prep, spec, record)
	_, err := m.StopAuthorized(t.Context(), id, spec.CommandSHA256, op(7))
	deletedPairCheck(t, err)
	for i, next := range restarts {
		restartTeardownFork(t, m, add, id, next, op(10+i), int64(i+2))
	}
	_, err = m.Delete(t.Context(), m.active.OperationID, m.active.CommandSHA256, op(8))
	deletedPairCheck(t, err)
	c.Action, c.OperationID, c.SnapshotManifestSHA256, c.IssuedAt = "delete", op(9), manifest.SHA256(), time.Now().UTC()
	_, err = (&PersistentFleet{p: q.FleetProfile}).Snapshot(t.Context(), c)
	deletedPairCheck(t, err)
	return id
}

// The synthetic disks have no ext4 guest. Use actual inode and content
// seals with the test copy function and the snapshot journal writers.
func captureTeardownPair(t *testing.T, root string, p Profile, c SnapshotCommand) snapshotRecord {
	t.Helper()
	a, b, err := sealRetainedPair(t.Context(), p, c.SourceStartOperationID)
	deletedPairCheck(t, err)
	manifest := SnapshotManifest{Version: 1, Command: c, Consistency: "offline", Durability: "local_ready", Root: SnapshotDisk{a.Bytes, a.SHA256}, Data: SnapshotDisk{b.Bytes, b.SHA256}, CreatedAt: time.Now().UTC()}
	record := snapshotRecord{Command: c, Manifest: manifest, Root: a, Data: b}
	(&inventoryNodeHeld{root: root, source: p}).capture(t, record)
	return record
}

func launchTeardownFork(t *testing.T, q RecoveryInventoryRequest, prep PersistentOwnership, spec SnapshotRestoreSpec, record snapshotRecord) *PersistentManager {
	t.Helper()
	root, id, uid := q.FleetProfile.Workspace, spec.OperationID, prep.RuntimeUID
	restore := snapshotRestoreRecord{Spec: spec, Manifest: record.Manifest}
	inventoryJSON(t, root, "fleet/"+id+".json", snapshotRestoreRoute(q.FleetProfile, spec, uid, uid))
	m := teardownMachine(t, q, id)
	ws := m.p.Workspace
	refs := filepath.Join(root, snapshotRestoreDirectory)
	deletedPairCheck(t, os.MkdirAll(refs, 0700))
	deletedPairCheck(t, snapshotWrite(refs, id+".json", restore))
	deletedPairCheck(t, snapshotWrite(ws, restoreMarkerName, restore))
	jail := filepath.Join(ws, "persistent-disks", id, "jails/firecracker", id, "root")
	for _, disk := range []string{"root.ext4", "data.ext4"} {
		deletedPairCheck(t, os.Remove(filepath.Join(jail, disk)))
	}
	dir, err := os.Open(ws)
	deletedPairCheck(t, err)
	defer dir.Close()
	deletedPairCheck(t, cloneSnapshotRestore(t.Context(), filepath.Join(root, snapshotArtifactDirectory), record, dir, m.p, restore))
	deletedPairCheck(t, snapshotWrite(ws, restorePreparedMarkerName, restore))
	prep.RootDisk, prep.DataDisk = inventoryObject(t, filepath.Join(jail, "root.ext4")), inventoryObject(t, filepath.Join(jail, "data.ext4"))
	prep.RootSize, prep.DataSize = record.Root.Bytes, record.Data.Bytes
	prep.CommandSHA256, prep.PreparedAtUTC = spec.CommandSHA256, time.Now().UTC()
	writeTeardownPreparation(t, ws, prep)
	m.active.CommandSHA256, m.active.StartedAt = spec.CommandSHA256, prep.PreparedAtUTC
	m.active.GuestBootID = "fedcba98-7654-3210-fedc-ba9876543210"
	m.active.Evidence.GuestBootID = m.active.GuestBootID
	start := m.active
	start.State, start.Evidence, start.GuestBootID = "starting", Evidence{}, ""
	inventoryJSON(t, ws, "persistent/"+id+".intent.json", start)
	inventoryJSON(t, ws, "persistent/"+id+".started.json", m.active)
	return m
}

func TestTeardownDeletedFork(t *testing.T) {
	q, add := inventoryFixture(t)
	id := addOrdinaryTeardownPair(t, &q, add)
	root := q.FleetProfile.Workspace
	before := deletedOwnerTree(t, root)
	ws, err := os.Open(root)
	deletedPairCheck(t, err)
	defer ws.Close()
	history, err := VerifyDeletedSnapshotHistoryAt(t.Context(), ws)
	if err != nil || len(history) != 1 {
		t.Fatal("snapshot drain", err)
	}
	graph, err := InspectTeardownInventory(t.Context(), q)
	deletedPairCheck(t, err)
	snapshots, _, _ := RebootNodeHeldBindings(graph)
	b := RebootRestoreBindings(graph)[id]
	if !graph.Valid() || b.Import() || snapshots[b.SnapshotID] != history[0].Binding || b.ManifestSHA256 != history[0].Binding.ManifestSHA256 || len(restoreNodes(graph, id)) != 3 {
		t.Fatal("incomplete fork evidence")
	}
	again, err := InspectTeardownInventory(t.Context(), q)
	if err != nil || graph.SHA256() != again.SHA256() {
		t.Fatal("teardown replay", err)
	}
	_, err = InspectRecoveryInventory(t.Context(), q)
	requireInventoryRefusal(t, err, RecoveryRefusalDeletedOwnerHistory)
	_, err = inspectRecoveryInventoryHeld(t.Context(), q, func(RecoveryGraph) error {
		t.Fatal("teardown-only evidence reached the recovery callback")
		return nil
	})
	requireInventoryRefusal(t, err, RecoveryRefusalDeletedOwnerHistory)
	if before != deletedOwnerTree(t, root) {
		t.Fatal("readers changed retained evidence")
	}
}

func TestTeardownDeletedForkRefusals(t *testing.T) {
	for _, tc := range []struct{ name, reason string }{
		{"missing-reference", RecoveryRefusalRestoreRecord},
		{"missing-prepared", RecoveryRefusalUnfinishedRestore},
		{"missing-restore", RecoveryRefusalRestoreRecord},
		{"substituted-prepared", RecoveryRefusalRestoreRecord},
		{"reordered-prepared", RecoveryRefusalRestoreRecord},
		{"foreign-fork-machine", RecoveryRefusalRestoreRecord},
		{"foreign-fork-project", RecoveryRefusalRestoreRecord},
		{"foreign-source", RecoveryRefusalRestoreRecord},
		{"unrelated-manifest", RecoveryRefusalRestoreRecord},
		{"missing-pair", RecoveryRefusalRestoreRecord},
		{"missing-tombstone", RecoveryRefusalUnfinishedSnapshot},
		{"missing-stop-intent", RecoveryRefusalRestoreRecord},
		{"missing-delete-receipt", RecoveryRefusalUnfinishedDeletion},
		{"snapshot-disk-alias", RecoveryRefusalRestoreRecord},
		{"wrong-runtime-profile", RecoveryRefusalRestoreRecord},
		{"restore-before-capture", RecoveryRefusalRestoreRecord},
		{"shared-delete-operation", RecoveryRefusalRestoreRecord},
		{"import", RecoveryRefusalDeletedOwnerHistory},
		{"disk-remains", RecoveryRefusalDeletedOwnerStorageRemains},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, add := inventoryFixture(t)
			id := addOrdinaryTeardownPair(t, &q, add)
			root := q.FleetProfile.Workspace
			ws := filepath.Join(root, "fleet", id)
			ref := filepath.Join(root, snapshotRestoreDirectory, id+".json")
			var r snapshotRestoreRecord
			readInventoryRecord(t, ref, &r)
			prefix := filepath.Join(root, snapshotArtifactDirectory, r.Spec.SnapshotID)
			switch tc.name {
			case "missing-reference":
				deletedPairCheck(t, os.Remove(ref))
			case "missing-prepared":
				deletedPairCheck(t, os.Remove(filepath.Join(ws, restorePreparedMarkerName)))
			case "missing-restore":
				deletedPairCheck(t, os.Remove(filepath.Join(ws, restoreMarkerName)))
			case "substituted-prepared":
				r.Spec.Identity.Nonce = snapshotHash("other")
				inventoryJSON(t, ws, restorePreparedMarkerName, r)
			case "reordered-prepared":
				early := time.Unix(1, 0)
				deletedPairCheck(t, os.Chtimes(filepath.Join(ws, restorePreparedMarkerName), early, early))
			case "foreign-fork-machine":
				q.Owners[1].MachineID = strings.Repeat("3", 32)
			case "foreign-fork-project":
				q.Owners[1].ProjectID = strings.Repeat("4", 32)
			case "foreign-source":
				q.Owners[0].MachineID = strings.Repeat("5", 32)
			case "unrelated-manifest":
				// Rewrite all three self-consistent restore records and the
				// route. The deleted local pair still binds the real manifest.
				r.Manifest.Root.SHA256 = snapshotHash("other")
				r.Spec.ManifestSHA256 = r.Manifest.SHA256()
				for _, path := range []string{ref, filepath.Join(ws, restoreMarkerName), filepath.Join(ws, restorePreparedMarkerName)} {
					deletedPairWrite(t, path, r)
				}
				inventoryJSON(t, root, "fleet/"+id+".json", snapshotRestoreRoute(q.FleetProfile, r.Spec, 65538, 65538))
			case "missing-pair":
				deletedPairCheck(t, os.RemoveAll(filepath.Dir(prefix)))
			case "missing-tombstone":
				deletedPairCheck(t, os.Remove(prefix+".deleted.json"))
			case "missing-stop-intent":
				deletedPairCheck(t, os.Remove(filepath.Join(ws, persistentJournalName, id+".stop-intent.json")))
			case "missing-delete-receipt":
				deletedPairCheck(t, os.Remove(filepath.Join(root, RebootDeletedOwnerRecordPath(id, id, "receipt"))))
			case "snapshot-disk-alias", "wrong-runtime-profile", "restore-before-capture":
				var p PersistentOwnership
				readInventoryRecord(t, filepath.Join(ws, "persistent-ownership", id+".prepared.json"), &p)
				switch tc.name {
				case "snapshot-disk-alias":
					var pair snapshotPairSeal
					readInventoryRecord(t, filepath.Join(prefix, "seals.json"), &pair)
					p.RootDisk = ObjectIdentity{pair.Root.Device, pair.Root.Inode}
				case "wrong-runtime-profile":
					p.RuntimeProfileSHA256 = snapshotHash("other")
				case "restore-before-capture":
					p.PreparedAtUTC = r.Manifest.CreatedAt.Add(-time.Second)
				}
				writeTeardownPreparation(t, ws, p)
			case "shared-delete-operation":
				var d SnapshotCommand
				readInventoryRecord(t, prefix+".deleted.json", &d)
				var receipt DeleteReceipt
				readInventoryRecord(t, filepath.Join(root, RebootDeletedOwnerRecordPath(id, id, "receipt")), &receipt)
				receipt.DeleteOperationID = d.OperationID
				for _, phase := range []string{"intent", "receipt"} {
					inventoryJSON(t, root, RebootDeletedOwnerRecordPath(id, id, phase), receipt)
				}
			case "import":
				inventoryJSON(t, ws, importMarkerName, r)
			case "disk-remains":
				deletedPairCheck(t, os.MkdirAll(filepath.Join(ws, "persistent-disks", id), 0700))
			}
			before := deletedOwnerTree(t, root)
			g, err := InspectTeardownInventory(t.Context(), q)
			requireInventoryRefusal(t, err, tc.reason)
			if len(g.Nodes) != 0 || before != deletedOwnerTree(t, root) {
				t.Fatal("refusal exposed partial inventory or changed workspace")
			}
		})
	}
}
