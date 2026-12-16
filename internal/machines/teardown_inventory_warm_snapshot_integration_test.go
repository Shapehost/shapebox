//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// A warm resume owns the running incarnation, but the original create still
// owns both disks. Exercise real store admissions with synthetic node receipts.
func TestTeardownWarmSnapshotSource(t *testing.T) {
	t.Run("pair deleted first", func(t *testing.T) { testTeardownWarmSnapshotSource(t, true) })
	t.Run("owner deleted first", func(t *testing.T) { testTeardownWarmSnapshotSource(t, false) })
}

type warmSnapshotHistory struct {
	initial, head Command
	resumed       hostruntime.ResumeResult
	stopped       RuntimeObservation
	manifest      hostruntime.SnapshotManifest
	pair          SnapshotOperation
	result        hostruntime.CheckpointCleanupResult
}

func makeWarmSnapshotHistory(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, template Template, pairFirst bool, onReady func(hostruntime.SnapshotManifest)) warmSnapshotHistory {
	t.Helper()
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
		if state == "ready" {
			verifySnapshotCaptureDelivery(t, s, ctx, cert, head, snap)
		} else if _, err := s.AuthorizeSnapshot(ctx, cert, cmd.OperationID, cmd.SHA256()); err != nil {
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
	if onReady != nil {
		onReady(manifest)
	}
	deletePair := func() SnapshotOperation {
		t.Helper()
		pair, _, err := s.DeleteSnapshot(ctx, "operator", execProject, snap.ID, "delete-pair")
		if err != nil {
			t.Fatal("delete pair", err)
		}
		finish(pair.Command, "deleted")
		return pair
	}
	var pair SnapshotOperation
	if pairFirst {
		pair = deletePair()
	}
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
	if !pairFirst {
		pair = deletePair()
	}
	return warmSnapshotHistory{initial: initial, head: head, resumed: resumed, stopped: stopped, manifest: manifest, pair: pair, result: result}
}

func testTeardownWarmSnapshotSource(t *testing.T, pairFirst bool) {
	s, ctx, template, q := teardownSnapshotNode(t)
	cert := deliveryCert(t, s.db, ctx, "node-a")
	h := makeWarmSnapshotHistory(t, s, ctx, cert, template, pairFirst, nil)
	initial, head, resumed, stopped := h.initial, h.head, h.resumed, h.stopped
	machine, c, pair, result, cleanup := initial.MachineID, h.manifest.Command, h.pair, h.result, h.result.Command
	if _, err := s.db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true WHERE node_id=$1`, head.NodeID); err != nil {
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

	if err = teardownCheckpointDeletion(ctx, tx, owner, head.NodeID, head.NodeGeneration); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted checkpoint without its verified capture", err)
	}
	for name, change := range map[string]func(*teardownSnapshotEvidence){
		"wrong source":   func(e *teardownSnapshotEvidence) { e.Source = initial },
		"wrong owner":    func(e *teardownSnapshotEvidence) { e.Capture.DiskOwnerOperationID = head.OperationID },
		"wrong stop":     func(e *teardownSnapshotEvidence) { e.Capture.StopOperationID = initial.OperationID },
		"wrong shutdown": func(e *teardownSnapshotEvidence) { e.Capture.ShutdownEvidenceSHA256 = strings.Repeat("0", 64) },
		"changed disk":   func(e *teardownSnapshotEvidence) { e.Manifest.Data.Bytes++ },
		"before stop":    func(e *teardownSnapshotEvidence) { e.Manifest.CreatedAt = terminal.StoppedAt.Add(-time.Millisecond) },
		"after cleanup": func(e *teardownSnapshotEvidence) {
			e.Manifest.CreatedAt = result.Deleted.DeletedAt.Add(time.Millisecond)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := history[0]
			change(&changed)
			if err := teardownWarmCaptures(ctx, tx, owner, head, terminal, result, []teardownSnapshotEvidence{changed}); !errors.Is(err, ErrConflict) {
				t.Fatal("accepted changed warm capture", err)
			}
		})
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	got, err := s.teardownEvidence(ctx, teardownFixtureSchema(ctx, s), "admin", head.NodeID, head.NodeGeneration, q.OperationID)
	want := teardownTerminalProof{Owner: owner, HeadOperationID: head.OperationID, GenerationSHA256: head.NodeGeneration, StopSHA256: checkpointDeletedDigest(stopped.Status), DeleteSHA256: checkpointDeletedDigest(result)}
	if err != nil || got == nil || len(got.Owners) != 1 || got.Owners[0] != want || len(got.ordinary) != 0 || got.Paired == nil || len(got.Paired.Snapshots) != 1 || len(got.Paired.Restores) != 0 {
		t.Fatal("wrong terminal or capture count", err)
	}
	pairProof := got.Paired.Snapshots[0]
	if pairProof.Binding != history[0].Binding || pairProof.CaptureSHA256 != c.SHA256() || pairProof.DeleteSHA256 != pair.Command.SHA256() {
		t.Fatal("wrong warm pair")
	}
	checkSignedPairedReview(t, s, ctx, head.NodeID, q.OperationID, got)

	// Change both copies of the completion time together. The applied
	// observation must precede completion even when the JSONB copy agrees.
	const backdateStop = `UPDATE machine_stops s SET completed_at=v.received_at-interval '1 microsecond',
 completion=jsonb_set(s.completion,'{completed_at}',to_jsonb(to_char((v.received_at-interval '1 microsecond') AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')))
 FROM machine_runtime_observations v JOIN machines m ON m.id=v.machine_id AND v.applied_revision=m.observed_revision-1
 WHERE s.machine_id=m.id AND s.create_operation_id=v.operation_id`
	for name, query := range map[string]string{
		"stop operation after request": `UPDATE operations SET created_at=(SELECT requested_at+interval '1 microsecond' FROM machine_stops) WHERE action='machine.stop'`,
		"stop requested after applied observation": `UPDATE machine_stops s SET requested_at=v.received_at+interval '1 microsecond'
 FROM machine_runtime_observations v JOIN machines m ON m.id=v.machine_id AND v.applied_revision=m.observed_revision-1
 WHERE s.machine_id=m.id AND s.create_operation_id=v.operation_id`,
		"cleanup after machine release":           `UPDATE operations SET created_at=(SELECT released_at+interval '1 microsecond' FROM machine_reservations) WHERE action='machine.checkpoint.delete'`,
		"stop before applied observation":         backdateStop,
		"cleanup before capture admission":        `UPDATE operations SET created_at=(SELECT (command->>'issued_at')::timestamptz-interval '1 microsecond' FROM disk_snapshots) WHERE action='machine.checkpoint.delete'`,
		"cleanup before capture ready":            `UPDATE operations SET created_at=(SELECT ready_at-interval '1 microsecond' FROM disk_snapshots) WHERE action='machine.checkpoint.delete'`,
		"capture admitted before issue":           `UPDATE operations SET created_at=(SELECT (command->>'issued_at')::timestamptz-interval '1 microsecond' FROM disk_snapshots) WHERE action='snapshot.create'`,
		"pair deletion admitted after completion": `UPDATE operations SET created_at=(SELECT deleted_at+interval '1 microsecond' FROM disk_snapshots) WHERE action='snapshot.delete'`,
		"checkpoint deletion request":             `UPDATE operations SET request_sha256=decode(repeat('00',32),'hex') WHERE action='machine.checkpoint.delete'`,
		"capture request":                         `UPDATE operations SET request_sha256=decode(repeat('00',32),'hex') WHERE action='snapshot.create'`,
		"pair deletion request":                   `UPDATE operations SET request_sha256=decode(repeat('00',32),'hex') WHERE action='snapshot.delete'`,
		"stop replay digest":                      `UPDATE operations SET request_sha256=decode(repeat('00',32),'hex') WHERE action='machine.stop'`,
		"stop completion":                         `UPDATE machine_stops SET completion=completion-'compute_released'`,
		"attempt missing":                         `DELETE FROM checkpoint_resume_attempts`,
		"changed cleanup":                         `UPDATE operations SET observed_state='{}' WHERE action='machine.checkpoint.delete'`,
		"changed assignment":                      `UPDATE machine_command_receipts SET command_sha256=repeat('0',64) WHERE operation_id IN (SELECT resume_operation_id FROM machine_checkpoints)`,
		"capture target":                          `UPDATE disk_snapshots SET command=jsonb_set(command,'{source_start_operation_id}',command->'disk_owner_operation_id')`,
		"deleted pair digest":                     `UPDATE snapshot_operations SET result_sha256=decode(repeat('00',32),'hex') WHERE action='delete'`,
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := s.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err = tx.ExecContext(ctx, "SET LOCAL session_replication_role=replica"); err != nil {
				t.Fatal(err)
			}
			res, err := tx.ExecContext(ctx, query)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				t.Fatal("expected one changed row", n, err)
			}
			if err = teardownDeletedOwners(ctx, tx, head.NodeID, g, []hostruntime.RecoveryOwnerClaim{owner}); !errors.Is(err, ErrConflict) {
				t.Fatal("accepted changed history", err)
			}
		})
	}
}
