//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// A warm resume owns the running incarnation, but the original create still
// owns both disks. Exercise real store admissions with synthetic node receipts.
func TestTeardownWarmSnapshotSourceRefused(t *testing.T) {
	s, ctx, template, q := teardownSnapshotNode(t)
	cert := deliveryCert(t, s.db, ctx, "node-a")
	initial := execStoreMachine(t, s, ctx, cert, template, "initial")
	head, resumed := collectionResumeAttempt(t, s, ctx, cert, initial, "resume", nil)
	if _, _, err := s.CompleteResume(ctx, cert, resumed); err != nil {
		t.Fatal("resume", err)
	}
	machine := initial.MachineID
	stop, _, err := s.Stop(ctx, "operator", execProject, machine, "stop")
	if err != nil {
		t.Fatal("stop", err)
	}
	running := RuntimeObservation{OperationID: head.OperationID, CommandSHA256: head.SHA256(), Status: resumed.Status}
	stopped := shutdownObservation(t, head, running, stop.OperationID)
	disks := resumed.Command.Manifest.Artifacts
	fs := func(uuid string, size int64) *hostruntime.FilesystemCleanEvidence {
		return &hostruntime.FilesystemCleanEvidence{
			Version: 1, Scope: "ext4_superblock_clean_v1", UUID: strings.Repeat(uuid, 32),
			FilesystemBytes: size, BlockSize: 4096, SuperblockSHA256: strings.Repeat("a", 64),
			CleanlyUnmounted: true, ChecksumVerified: true, OrphansAbsent: true, ErrorsAbsent: true,
		}
	}
	proof := stopped.Status.Shutdown
	proof.RootFilesystem = fs("b", disks.Root.Bytes)
	proof.DataFilesystem = fs("c", disks.Data.Bytes)
	if got, _, err := s.ObserveRuntime(ctx, cert, stopped); err != nil || !got.Applied {
		t.Fatal("stopped observation", err)
	}
	if _, _, err := s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: head.SHA256(), Status: stopped.Status}); err != nil {
		t.Fatal("complete stop", err)
	}

	snap, _, err := s.CreateSnapshot(ctx, "operator", execProject, machine, "capture")
	if err != nil {
		t.Fatal("capture", err)
	}
	c := snap.Command
	if c.DiskOwnerOperationID != initial.OperationID || c.SourceStartOperationID != head.OperationID ||
		c.SourceStartCommandSHA256 != head.SHA256() || c.SourceGeneration != 2 || c.SourceAssignmentID != head.AssignmentID ||
		c.SourceAssignmentEpoch != head.Epoch || c.StopOperationID != stop.OperationID || c.ShutdownEvidenceSHA256 != hostruntime.ShutdownEvidenceSHA256(*proof) {
		t.Fatal("wrong capture lineage")
	}
	manifest := hostruntime.SnapshotManifest{
		Version: 1, Command: c, Consistency: "offline", Durability: "local_ready", CreatedAt: c.IssuedAt,
		Root: hostruntime.SnapshotDisk{Bytes: disks.Root.Bytes, SHA256: strings.Repeat("b", 64)},
		Data: hostruntime.SnapshotDisk{Bytes: disks.Data.Bytes, SHA256: strings.Repeat("c", 64)},
	}
	finish := func(cmd hostruntime.SnapshotCommand, state string) {
		t.Helper()
		if _, err := s.AuthorizeSnapshot(ctx, cert, cmd.OperationID, cmd.SHA256()); err != nil {
			t.Fatal("authorize snapshot", state, err)
		}
		receipt := hostruntime.SnapshotResult{
			Version: 1, OperationID: cmd.OperationID, CommandSHA256: cmd.SHA256(), SnapshotID: snap.ID,
			State: state, Manifest: &manifest, ManifestSHA256: manifest.SHA256(),
		}
		if _, _, err := s.CompleteSnapshot(ctx, cert, receipt); err != nil {
			t.Fatal(state, err)
		}
	}
	finish(c, "ready")
	pair, _, err := s.DeleteSnapshot(ctx, "operator", execProject, snap.ID, "delete-pair")
	if err != nil {
		t.Fatal("delete pair", err)
	}
	finish(pair.Command, "deleted")

	del, _, err := s.DeleteCheckpointMachine(ctx, "operator", execProject, machine, "delete-owner")
	if err != nil {
		t.Fatal("delete owner", err)
	}
	cleanup := *del.CleanupCommand
	if _, err = s.AuthorizeCheckpointCleanup(ctx, cert, del.ID, cleanup.SHA256()); err != nil {
		t.Fatal("authorize cleanup", err)
	}
	now := time.Now().UTC()
	result := hostruntime.CheckpointCleanupResult{
		Version: 1, Command: cleanup, CompletedAt: now, ArtifactsRemoved: true,
		Deleted: hostruntime.DeleteReceipt{
			Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: head.OperationID,
			CommandSHA256: head.SHA256(), DeleteOperationID: cleanup.OperationID, ProfileSHA256: cleanup.ProfileSHA256,
			DeletedAt: now, RuntimeStopped: true, DisksRemoved: true,
		},
	}
	if _, _, err = s.CompleteCheckpointCleanup(ctx, cert, result); err != nil {
		t.Fatal("cleanup", err)
	}
	if _, err = s.db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true WHERE node_id=$1`, head.NodeID); err != nil {
		t.Fatal(err)
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	g, _, err := teardownQualification(ctx, tx, head.NodeID, head.NodeGeneration, q.OperationID)
	if err != nil {
		t.Fatal("qualification", err)
	}
	if err = teardownStorageHolds(ctx, tx, head.NodeID); err != nil {
		t.Fatal("holds", err)
	}
	history, err := teardownSnapshotHistory(ctx, tx, head.NodeID, g)
	if err != nil || len(history) != 1 || history[0].Source.SHA256() != head.SHA256() ||
		history[0].Capture.SHA256() != c.SHA256() || history[0].Delete.SHA256() != pair.Command.SHA256() {
		t.Fatal("snapshot history", err)
	}
	if restores, err := teardownSnapshotRestores(ctx, tx, history[0].Source, history[0].Manifest); err != nil || len(restores) != 0 {
		t.Fatal("restore history", err)
	}
	owner := hostruntime.RecoveryOwnerClaim{OwnerOperationID: initial.OperationID, MachineID: machine, ProjectID: execProject}
	var terminal hostruntime.PersistentStatus
	if err = teardownResumeStop(ctx, tx, owner, resumed, result, &terminal); err != nil || !sameCheckpointJSON(terminal, stopped.Status) {
		t.Fatal("resume stop", err)
	}
	row, err := checkpointDeletedRead(ctx, tx, machine, head.NodeGeneration, false)
	if err != nil {
		t.Fatal("checkpoint history", err)
	}
	if _, err = checkpointDeletedBinding(row, initial.OperationID, execProject, head.NodeID, head.NodeGeneration, cleanup.ProfileSHA256, head.OperationID); err != nil {
		t.Fatal("checkpoint deletion binding", err)
	}
	// The issuer currently routes any capture to ordinary machine deletion.
	// The warm branch also excludes snapshot history, even a deleted pair.
	if err = teardownDeletedOwners(ctx, tx, head.NodeID, g, []hostruntime.RecoveryOwnerClaim{owner}); !errors.Is(err, ErrConflict) {
		t.Fatal("mixed owner", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := s.teardownEvidence(ctx, teardownFixtureSchema(ctx, s), "admin", head.NodeID, head.NodeGeneration, q.OperationID); !errors.Is(err, ErrConflict) || got != nil {
		t.Fatal("expected issuer refusal", err)
	}
}
