//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func testColdOwnerLifecycle(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, cold CheckpointColdOperation, prior hostruntime.PersistentStatus) {
	t.Helper()
	if _, _, err := s.Start(ctx, "viewer", execProject, cold.MachineID, "viewer"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("viewer start", err)
	}
	// Admission must reject stale or forged ownership evidence without reserving compute.
	var saved []byte
	if err := db.QueryRowContext(ctx, `SELECT source_cleanup_receipt FROM machine_checkpoint_cold_recoveries WHERE operation_id=$1`, cold.OperationID).Scan(&saved); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []string{`UPDATE machine_checkpoint_cold_recoveries SET source_cleanup_receipt=NULL,source_disk_released_at=NULL WHERE operation_id=$1`, `UPDATE machine_checkpoint_cold_recoveries SET source_cleanup_receipt=jsonb_set(source_cleanup_receipt,'{command,cold,status,profile_sha256}',to_jsonb(repeat('f',64))) WHERE operation_id=$1`} {
		if _, err := db.ExecContext(ctx, mutation, cold.OperationID); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Start(ctx, "operator", execProject, cold.MachineID, "invalid-origin"); !errors.Is(err, ErrConflict) {
			t.Fatal("invalid origin admitted", err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE machine_checkpoint_cold_recoveries SET source_cleanup_receipt=$2,source_disk_released_at=clock_timestamp() WHERE operation_id=$1`, cold.OperationID, string(saved)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp() WHERE id=$1`, cold.Command.Template.ArtifactPolicyID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Start(ctx, "operator", execProject, cold.MachineID, "revoked-policy"); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("revoked artifacts admitted", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=NULL WHERE id=$1`, cold.Command.Template.ArtifactPolicyID); err != nil {
		t.Fatal(err)
	}
	var admitted int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE project_id=$1 AND action='machine.start'`, execProject).Scan(&admitted); err != nil || admitted != 0 {
		t.Fatal("denied start allocated", admitted, err)
	}
	m, replay, err := s.Start(ctx, "operator", execProject, cold.MachineID, "restart-collected")
	if err != nil || replay {
		t.Fatal("restart", err)
	}
	again, replay, err := s.Start(ctx, "operator", execProject, cold.MachineID, "restart-collected")
	if err != nil || !replay || again.CurrentOperationID != m.CurrentOperationID {
		t.Fatal("restart replay", err)
	}
	c, err := s.NextCommand(ctx, cert)
	if err != nil || c == nil || c.OperationID != m.CurrentOperationID || c.Version != 2 || c.CheckpointColdRecovery != nil || c.CheckpointResume != nil || c.ColdOrigin == nil || c.DiskOwnerOperationID != cold.OperationID || c.Generation != cold.Command.Generation+1 || c.PreviousOperationID != cold.OperationID || c.AssignmentID == cold.Command.AssignmentID {
		t.Fatal("restart binding", c, err)
	}
	if _, err = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	if _, err = s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	status := prior
	status.OperationID = c.OperationID
	status.CommandSHA256 = c.SHA256()
	status.State = "running"
	status.GuestBootID = "01234567-89ab-cdef-0123-456789abc123"
	status.Evidence.GuestBootID = status.GuestBootID
	status.StoppedAt = nil
	status.StartedAt = time.Now().UTC()
	status.Evidence.CleanupVerified = false
	if _, _, err = s.ObserveRuntime(ctx, cert, RuntimeObservation{ReportKey: strings.Repeat("7", 32), OperationID: c.OperationID, CommandSHA256: c.SHA256(), ObservedAt: time.Now().UTC(), Status: status}); err != nil {
		t.Fatal("running", err)
	}
	current := *c
	for _, key := range []string{"cold-owner-warm-one", "cold-owner-warm-two"} {
		checkColdOwnerSuspendAnchor(t, s, db, ctx, current, key, saved)
		previous := current
		current = warmCleanupCycle(t, s, ctx, cert, current, key)
		source := current.CheckpointResume.Manifest.Source
		if source.GuestBootID != status.GuestBootID || source.StartOperationID != previous.OperationID || source.StartCommandSHA256 != previous.SHA256() || source.DiskOwnerOperationID != cold.OperationID {
			t.Fatal("wrong checkpoint source after recovered-owner restart")
		}
		if current.ColdOrigin == nil || current.ColdOrigin.SHA256() != c.ColdOrigin.SHA256() || current.DiskOwnerOperationID != cold.OperationID {
			t.Fatal("lost cold ownership")
		}
	}
	listed, err := s.List(ctx, "operator", execProject)
	if err != nil {
		t.Fatal("list ownership", err)
	}
	found := false
	for _, m := range listed {
		if m.ID == current.MachineID {
			found = true
			if !m.ColdRecovered || m.ColdSourceHeld || !m.CheckpointHeld || m.ColdPending {
				t.Fatal("UI ownership projection", m)
			}
		}
	}
	if !found {
		t.Fatal("missing current machine")
	}
	stop, _, err := s.Stop(ctx, "operator", execProject, current.MachineID, "stop-final")
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err = db.QueryRowContext(ctx, `SELECT report FROM machine_runtime_observations WHERE operation_id=$1 ORDER BY received_at DESC LIMIT 1`, current.OperationID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var observation RuntimeObservation
	if err = json.Unmarshal(raw, &observation); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	observation.Status.State = "stopped"
	observation.Status.StoppedAt = &now
	observation.Status.Evidence.CleanupVerified = true
	observation.ReportKey = strings.Repeat("6", 32)
	observation.ObservedAt = now
	if _, _, err = s.ObserveRuntime(ctx, cert, observation); err != nil {
		t.Fatal("final stopped observation", err)
	}
	if _, _, err = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: current.SHA256(), Status: observation.Status}); err != nil {
		t.Fatal("final stop", err)
	}
	cleanup, _, err := s.DeleteCheckpointMachine(ctx, "operator", execProject, current.MachineID, "final-owner-cleanup")
	if err != nil {
		t.Fatal("final owner cleanup", err)
	}
	q := *cleanup.CleanupCommand
	if q.Cold != nil || q.Abort != nil || q.DiskOwnerOperationID != cold.OperationID || q.StartOperationID != current.OperationID || len(q.Checkpoints) != 2 {
		t.Fatal("historical cold row intercepted new owner")
	}
	receipt := hostruntime.CheckpointCleanupResult{Version: 1, Command: q, ArtifactsRemoved: true, CompletedAt: now, Deleted: hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: q.StartOperationID, CommandSHA256: q.StartCommandSHA256, DeleteOperationID: q.OperationID, ProfileSHA256: q.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}}
	if _, _, err = s.CompleteCheckpointCleanup(ctx, cert, receipt); err != nil {
		t.Fatal("final cleanup", err)
	}
	checkpointDeletedMachine(t, ctx, db, current.MachineID, current.OperationID, q.OperationID)
	var held int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations WHERE machine_id=$1 AND released_at IS NULL`, current.MachineID).Scan(&held); err != nil || held != 0 {
		t.Fatal("logical hold", held, err)
	}
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id WHERE c.machine_id=$1 AND r.released_at IS NULL`, current.MachineID).Scan(&held); err != nil || held != 0 {
		t.Fatal("checkpoint hold", held, err)
	}
}

// A valid collection receipt for the same cleanup command cannot replace
// the one pinned by the ordinary restart or by its warm successor.
func checkColdOwnerSuspendAnchor(t *testing.T, s *Store, db *sql.DB, ctx context.Context, current Command, key string, saved []byte) {
	t.Helper()
	var receipt hostruntime.CheckpointCleanupResult
	if err := json.Unmarshal(saved, &receipt); err != nil {
		t.Fatal(err)
	}
	origin := *current.ColdOrigin
	if coldReceiptHash(receipt) != origin.SourceCleanupSHA256 {
		t.Fatal("original collection receipt not pinned")
	}
	receipt.CompletedAt = receipt.CompletedAt.Add(time.Microsecond)
	origin.SourceCleanupSHA256 = coldReceiptHash(receipt)
	if origin.SHA256() == current.ColdOrigin.SHA256() || !origin.ValidFor(*receipt.Command.Cold, receipt) {
		t.Fatal("replacement must be independently valid and distinct")
	}
	replacement, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	write := func(raw []byte) {
		t.Helper()
		var id string
		if err := db.QueryRowContext(ctx, `UPDATE machine_checkpoint_cold_recoveries SET source_cleanup_receipt=$2 WHERE operation_id=$1 RETURNING operation_id`, current.DiskOwnerOperationID, string(raw)).Scan(&id); err != nil {
			t.Fatal(err)
		}
	}
	holds := func() string {
		t.Helper()
		var ids string
		if err := db.QueryRowContext(ctx, `SELECT COALESCE(string_agg(c.id,',' ORDER BY c.id),'')
            FROM machine_checkpoint_reservations r JOIN machine_checkpoints c ON c.id=r.checkpoint_id
            WHERE c.machine_id=$1 AND r.released_at IS NULL`, current.MachineID).Scan(&ids); err != nil {
			t.Fatal(err)
		}
		return ids
	}
	before := holds()
	write(replacement)
	if _, replay, err := s.Suspend(ctx, "operator", execProject, current.MachineID, key); !errors.Is(err, ErrConflict) || replay {
		t.Fatal("changed collection anchor", replay, err)
	}
	var allocated bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM operations WHERE project_id=$1 AND action='machine.suspend' AND idempotency_key=$2)`, execProject, key).Scan(&allocated); err != nil || allocated || holds() != before {
		t.Fatal("refusal changed suspend allocation", allocated, err)
	}
	write(saved)
}
