//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

func TestAndroidSnapshotRequiresInitrdForFork(t *testing.T) {
	s, db, ctx, cert, source, template, _ := androidMachineFixture(t)
	snap := captureAndroidSnapshot(t, s, db, ctx, cert, source, template.Spec.ArtifactPolicyID, "")
	if _, _, err := s.RestoreSnapshot(ctx, "operator", execProject, snap.ID, "android-fork"); !errors.Is(err, ErrSnapshotInitramfsRequired) {
		t.Fatal("expected fork refusal without a pinned initrd", err)
	}
}

func TestAndroidSnapshotFork(t *testing.T) {
	// Pin the early-boot gate before qualifying the Android node and
	// issuing the source command. An existing capture cannot gain a gate.
	s, db, ctx, cert, _, legacy := execStoreFixture(t)
	policy := legacy.Spec.ArtifactPolicyID
	initrd := strings.Repeat("9", 64)
	if _, err := db.ExecContext(ctx, `UPDATE node_artifact_policies SET manifest=jsonb_set(manifest,'{initrd}',to_jsonb($1::text)) WHERE id=$2`, initrd, policy); err != nil {
		t.Fatal(err)
	}
	source := androidRunningMachine(t, s, db, ctx, cert, legacy)
	snap := captureAndroidSnapshot(t, s, db, ctx, cert, source, policy, initrd)
	fork, replay, err := s.RestoreSnapshot(ctx, "operator", execProject, snap.ID, "android-fork")
	if err != nil || replay || fork.ID == source.ID || fork.TemplateID != source.TemplateID ||
		fork.ProjectID != execProject || fork.NodeID != source.NodeID || fork.OperationID == source.OperationID ||
		fork.AssignmentID == source.AssignmentID || fork.Generation != 1 || fork.AssignmentEpoch != 1 || fork.CurrentOperationID != fork.OperationID {
		t.Fatal("unexpected Android fork admission", err)
	}
	listed := androidSnapshotMachine(t, s, ctx, fork.ID)
	if listed.TemplateID != fork.TemplateID || listed.NodeID != fork.NodeID || listed.NodeGenerationSHA256 != fork.NodeGenerationSHA256 ||
		listed.AssignmentID != fork.AssignmentID || listed.AssignmentEpoch != fork.AssignmentEpoch ||
		listed.Generation != fork.Generation || listed.OperationID != fork.OperationID || listed.CurrentOperationID != fork.CurrentOperationID {
		t.Fatal("fork inventory differs from admission")
	}
	cmd, err := s.NextCommand(ctx, cert)
	shape := hostruntime.AndroidRuntimeShape()
	if err != nil || cmd == nil || !cmd.Valid() || cmd.Action != "machine.restore" ||
		cmd.MachineID != fork.ID || cmd.OperationID != fork.OperationID || cmd.AssignmentID != fork.AssignmentID ||
		cmd.RestoreProjectID != execProject || cmd.SnapshotID != snap.ID || cmd.SnapshotManifestSHA256 != snap.ManifestSHA256 ||
		cmd.Template.RuntimeProfile == nil || *cmd.Template.RuntimeProfile != shape || cmd.Template.RuntimeProfileSHA256 != shape.SHA256() ||
		cmd.Template.ArtifactPolicyID != policy || cmd.RestoreIdentity == nil || cmd.RestoreIdentity.MachineID != fork.ID ||
		cmd.RestoreIdentity.OperationID != fork.OperationID || cmd.RestoreIdentity.SnapshotID != snap.ID {
		t.Fatal("fork command lost source manifest, Android profile or fresh identity", err)
	}
	var artifacts hostruntime.RuntimeArtifacts
	if json.Unmarshal(cmd.Artifacts, &artifacts) != nil || artifacts.Initrd != initrd || artifacts.Kernel != hostruntime.AndroidKernelSHA256 ||
		artifacts.RootFS != snap.Command.RootFSSHA256 || artifacts.DataDisk != snap.Command.DataDiskSHA256 {
		t.Fatal("fork artifacts differ from captured Android policy")
	}
}

func androidSnapshotMachine(t *testing.T, s *Store, ctx context.Context, id string) Machine {
	t.Helper()
	rows, err := s.List(ctx, "operator", execProject)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range rows {
		if m.ID == id {
			return m
		}
	}
	t.Fatal("Android machine absent from inventory")
	return Machine{}
}

// Use the command and running observation stored by the fixture. The guest
// shutdown, filesystem evidence and capture result are simulated.
func captureAndroidSnapshot(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, source Machine, policy, initrd string) Snapshot {
	t.Helper()
	// The basic Android fixture lacks the host profile used by snapshot grants.
	requalify(t, ctx, db, source.NodeID, qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation,profile_sha256}',to_jsonb(repeat('7',64)))`})
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	start, err := loadCommand(ctx, tx, source.NodeID, source.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err := tx.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE operation_id=$1`, source.OperationID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var running RuntimeObservation
	if json.Unmarshal(raw, &running) != nil || running.Status.State != "running" || running.CommandSHA256 != start.SHA256() {
		t.Fatal("expected running Android observation")
	}
	if _, _, err := s.CreateSnapshot(ctx, "operator", execProject, source.ID, "android-capture"); !errors.Is(err, ErrConflict) {
		t.Fatal("capture of running Android machine", err)
	}
	stop, _, err := s.Stop(ctx, "operator", execProject, source.ID, "android-stop")
	if err != nil {
		t.Fatal(err)
	}
	stopped := shutdownObservation(t, start, running, stop.OperationID)
	const rootBytes, dataBytes = 4 << 30, 8 << 30
	root := hostruntime.FilesystemCleanEvidence{Version: 1, Scope: "ext4_superblock_clean_v1", UUID: strings.Repeat("b", 32), FilesystemBytes: rootBytes, BlockSize: 4096, SuperblockSHA256: strings.Repeat("a", 64), CleanlyUnmounted: true, ChecksumVerified: true, OrphansAbsent: true, ErrorsAbsent: true}
	data := root
	data.UUID, data.FilesystemBytes = strings.Repeat("c", 32), dataBytes
	stopped.Status.Shutdown.RootFilesystem, stopped.Status.Shutdown.DataFilesystem = &root, &data
	if _, _, err := s.ObserveRuntime(ctx, cert, stopped); err != nil {
		t.Fatal("observe clean Android shutdown", err)
	}
	result := StopResult{StopOperationID: stop.OperationID, CommandSHA256: start.SHA256(), Status: stopped.Status}
	if _, _, err := s.CompleteStop(ctx, cert, result); err != nil {
		t.Fatal("complete Android stop", err)
	}
	snap, replay, err := s.CreateSnapshot(ctx, "operator", execProject, source.ID, "android-capture")
	if err != nil || replay {
		t.Fatal("Android capture admission", err)
	}
	cmd := snap.Command
	shape := hostruntime.AndroidRuntimeShape()
	listed := androidSnapshotMachine(t, s, ctx, source.ID)
	if listed.ObservedState != "stopped" || listed.DesiredState != "stopped" || !listed.RuntimeCurrent ||
		snap.SourceMachineID != listed.ID || snap.TemplateID != listed.TemplateID || snap.ProjectID != execProject ||
		cmd.ProjectID != snap.ProjectID || cmd.SnapshotID != snap.ID || cmd.OperationID != snap.CreateOperationID ||
		snap.NodeID != listed.NodeID || cmd.SourceNodeID != listed.NodeID || cmd.SourceNodeGenerationSHA256 != listed.NodeGenerationSHA256 ||
		cmd.SourceAssignmentID != listed.AssignmentID || cmd.SourceAssignmentEpoch != listed.AssignmentEpoch || cmd.SourceGeneration != listed.Generation ||
		cmd.SourceStartOperationID != listed.CurrentOperationID || cmd.DiskOwnerOperationID != listed.OperationID || cmd.StopOperationID != listed.LifecycleOperationID {
		t.Fatal("Android capture differs from stopped source inventory")
	}
	if !cmd.Valid() || cmd.SourceMachineID != source.ID || cmd.SourceStartOperationID != source.OperationID ||
		cmd.SourceStartCommandSHA256 != start.SHA256() || cmd.StopOperationID != stop.OperationID ||
		cmd.ShutdownEvidenceSHA256 != hostruntime.ShutdownEvidenceSHA256(*stopped.Status.Shutdown) ||
		cmd.RuntimeProfile == nil || *cmd.RuntimeProfile != shape || cmd.RuntimeProfileSHA256 != shape.SHA256() ||
		cmd.QualifiedProfileSHA256 != strings.Repeat("7", 64) || cmd.ArtifactPolicyID != policy ||
		cmd.KernelSHA256 != hostruntime.AndroidKernelSHA256 || cmd.InitrdSHA256 != initrd {
		t.Fatal("Android capture differs from stopped runtime or qualified artifacts")
	}
	if _, err := s.AuthorizeSnapshot(ctx, cert, snap.CreateOperationID, cmd.SHA256()); err != nil {
		t.Fatal("authorize Android capture", err)
	}
	manifest := hostruntime.SnapshotManifest{Version: 1, Command: cmd, Consistency: "offline", Durability: "local_ready",
		Root: hostruntime.SnapshotDisk{Bytes: rootBytes, SHA256: strings.Repeat("a", 64)},
		Data: hostruntime.SnapshotDisk{Bytes: dataBytes, SHA256: strings.Repeat("b", 64)}, CreatedAt: cmd.IssuedAt.Add(time.Millisecond)}
	complete := func(m hostruntime.SnapshotManifest) (SnapshotCompletion, bool, error) {
		return s.CompleteSnapshot(ctx, cert, hostruntime.SnapshotResult{Version: 1, OperationID: snap.CreateOperationID,
			CommandSHA256: cmd.SHA256(), SnapshotID: snap.ID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()})
	}
	// The same total disk budget cannot excuse swapped disk geometry.
	swapped := manifest
	swapped.Root, swapped.Data = swapped.Data, swapped.Root
	if _, _, err := complete(swapped); !errors.Is(err, ErrConflict) {
		t.Fatal("swapped Android disks", err)
	}
	if receipt, replay, err := complete(manifest); err != nil || replay || !receipt.DiskReservationHeld {
		t.Fatal("complete Android snapshot", err)
	}
	var charged int64
	if err := db.QueryRowContext(ctx, `SELECT disk_mib FROM snapshot_reservations WHERE snapshot_id=$1 AND released_at IS NULL`, snap.ID).Scan(&charged); err != nil || charged != (rootBytes+dataBytes)>>20 {
		t.Fatal("Android disk pair reservation", charged, err)
	}
	ready, err := s.GetSnapshot(ctx, "operator", execProject, snap.ID)
	if err != nil || ready.State != "ready" || ready.Manifest == nil || ready.ManifestSHA256 != manifest.SHA256() ||
		ready.Manifest.SHA256() != manifest.SHA256() || ready.Manifest.Root != manifest.Root || ready.Manifest.Data != manifest.Data {
		t.Fatal("retained Android manifest changed", err)
	}
	return ready
}
