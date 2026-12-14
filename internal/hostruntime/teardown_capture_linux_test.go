//go:build linux

package hostruntime

import (
	"path/filepath"
	"strings"
	"testing"
)

// A second capture of the same stopped runtime has no restore reference.
// Rebind every snapshot record together so only the retained resume and
// ownership can detect a substituted command or disk.
func TestTeardownWarmCaptureWithoutFork(t *testing.T) {
	q, _, st := teardownWarmFixture(t, true)
	root := q.FleetProfile.Workspace
	var restore snapshotRestoreRecord
	readInventoryRecord(t, filepath.Join(root, "fleet", q.Owners[1].OwnerOperationID, restoreMarkerName), &restore)
	original := filepath.Join(root, snapshotArtifactDirectory, restore.Spec.SnapshotID)
	var capture snapshotRecord
	var seals snapshotPairSeal
	var deletion SnapshotCommand
	readInventoryRecord(t, original+".intent.json", &capture)
	readInventoryRecord(t, original+"/seals.json", &seals)
	readInventoryRecord(t, original+".deleted.json", &deletion)
	capture.Command.OperationID = strings.Repeat("1", 32)
	capture.Command.SnapshotID = strings.Repeat("2", 32)
	prefix := filepath.Join(root, snapshotArtifactDirectory, capture.Command.SnapshotID)
	write := func(t *testing.T, r snapshotRecord) {
		t.Helper()
		r.Manifest.Command = r.Command
		r.Manifest.Root = SnapshotDisk{r.Root.Bytes, r.Root.SHA256}
		pair := seals
		pair.ManifestSHA256 = r.Manifest.SHA256()
		pair.Root.Bytes = r.Root.Bytes
		d := r.Command
		d.Action, d.OperationID, d.SnapshotManifestSHA256, d.IssuedAt = "delete", strings.Repeat("3", 32), pair.ManifestSHA256, deletion.IssuedAt
		deletedPairWrite(t, prefix+".intent.json", r)
		deletedPairWrite(t, prefix+"/seals.json", pair)
		deletedPairWrite(t, prefix+".ready.json", r)
		deletedPairWrite(t, prefix+".delete.json", d)
		deletedPairWrite(t, prefix+".deleted.json", d)
	}
	write(t, capture)
	g, err := InspectTeardownInventory(t.Context(), q)
	deletedPairCheck(t, err)
	bindings, _, _ := RebootNodeHeldBindings(g)
	if len(bindings) != 2 || len(RebootRestoreBindings(g)) != 1 {
		t.Fatal("expected two captures and one restore")
	}
	t.Run("capture after source deletion", func(t *testing.T) {
		name := filepath.Join(root, RebootCheckpointDeletedOwnerRecordPath(capture.Command.DiskOwnerOperationID, "completed.json"))
		var cleanup CheckpointCleanupResult
		readInventoryRecord(t, name, &cleanup)
		t.Cleanup(func() { deletedPairWrite(t, name, cleanup) })
		early := cleanup
		early.Deleted.DeletedAt = *st.StoppedAt
		early.CompletedAt = *st.StoppedAt
		if !early.ValidFor(cleanup.Command) || !capture.Manifest.CreatedAt.After(early.Deleted.DeletedAt) {
			t.Fatal("invalid early deletion fixture")
		}
		deletedPairWrite(t, name, early)
		_, err := InspectTeardownInventory(t.Context(), q)
		requireInventoryRefusal(t, err, RecoveryRefusalSnapshotRecord)
	})
	for _, name := range []string{"assignment", "epoch", "generation", "policy", "shutdown", "source-disk", "prepared-size"} {
		t.Run(name, func(t *testing.T) {
			r := capture
			switch name {
			case "assignment":
				r.Command.SourceAssignmentID = strings.Repeat("4", 32)
			case "epoch":
				r.Command.SourceAssignmentEpoch++
			case "generation":
				r.Command.SourceGeneration++
			case "policy":
				r.Command.ArtifactPolicyID = "another-policy"
			case "shutdown":
				r.Command.ShutdownEvidenceSHA256 = snapshotHash("other")
			case "source-disk":
				r.Root.Inode++
			case "prepared-size":
				ws := filepath.Join(root, "fleet", r.Command.DiskOwnerOperationID)
				var p PersistentOwnership
				readInventoryRecord(t, filepath.Join(ws, "persistent-ownership", st.OperationID+".prepared.json"), &p)
				p.RootSize += 4096
				r.Root.Bytes = p.RootSize
				writeTeardownPreparation(t, ws, p)
			}
			write(t, r)
			before := deletedOwnerTree(t, root)
			g, err := InspectTeardownInventory(t.Context(), q)
			requireInventoryRefusal(t, err, RecoveryRefusalSnapshotRecord)
			if len(g.Nodes) != 0 || before != deletedOwnerTree(t, root) {
				t.Fatal("refusal exposed partial inventory or changed workspace")
			}
		})
	}
}
